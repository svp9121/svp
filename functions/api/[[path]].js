const json = (d, s = 200, h = {}) =>
  new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", ...h } });
const rnd = (n = 32) => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(36)).join("").slice(0, n);
const sha256 = async s => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))]
  .map(b => b.toString(16).padStart(2, "0")).join("");
const sid = req => (req.headers.get("cookie") || "").match(/(?:^|;\s*)sid=(\w+)/)?.[1];
const toProject = r => ({ ...r, slide: !!r.slide, photos: JSON.parse(r.photos || "[]") });
const withUrls = (p, q) => ({
  ...p,
  photos: p.photos.map(k => `/api/media/${k.split("/").map(encodeURIComponent).join("/")}?${q}`),
});

// Every file actually stored in a project's R2 folder
async function listStored(env, pid) {
  const keys = [];
  let cursor;
  do {
    const l = await env.PHOTOS.list({ prefix: pid + "/", cursor });
    keys.push(...l.objects.map(o => o.key));
    cursor = l.truncated ? l.cursor : undefined;
  } while (cursor);
  return keys;
}

// Files that exist in R2: saved order first, then any extra files found in the folder
async function photosFor(env, pid, stored) {
  const existing = new Set(await listStored(env, pid));
  return [...new Set([...stored.filter(k => existing.has(k)), ...existing])];
}

async function isAdmin(req, env) {
  const id = sid(req);
  return !!id && !!(await env.DB.prepare("SELECT 1 FROM sessions WHERE id=? AND expires>?").bind(id, Date.now()).first());
}

export async function onRequest({ request, env, params }) {
  const url = new URL(request.url);
  const p = [].concat(params.path || []);
  const r = p.join("/");
  const m = request.method;
  const admin = await isAdmin(request, env);

  // Photos and videos from R2: public projects are open, private ones need admin or a share token
  if (p[0] === "media") {
    const key = p.slice(1).join("/");
    const pid = key.split("/")[0];
    const proj = await env.DB.prepare("SELECT visibility FROM projects WHERE id=?").bind(pid).first();
    if (!proj) return json({ error: "Not found" }, 404);
    const t = url.searchParams.get("t");
    const ok = proj.visibility === "public" || admin || (t && await env.DB.prepare(
      "SELECT 1 FROM shares WHERE token=? AND project_id=? AND (expires IS NULL OR expires>?)")
      .bind(t, pid, Date.now()).first());
    if (!ok) return json({ error: "Forbidden" }, 403);
    const obj = await env.PHOTOS.get(key, { range: request.headers });
    if (!obj) return json({ error: "Not found" }, 404);
    const h = new Headers();
    obj.writeHttpMetadata(h);
    h.set("etag", obj.httpEtag);
    h.set("accept-ranges", "bytes");
    h.set("cache-control", proj.visibility === "public" ? "public, max-age=86400" : "private, no-store");
    const isMedia = /^(jpe?g|png|webp|gif|avif|bmp|mp4|webm|mov|m4v)$/i.test(key.split(".").pop());
    // Files other than photos/videos (ZIP, PDF, RAW...) always download; ?dl=1 forces download for media too
    if (url.searchParams.has("dl") || !isMedia) h.set("content-disposition", `attachment; filename="${key.split("/").pop()}"`);
    h.set("x-content-type-options", "nosniff");
    // Range responses need exact byte info, otherwise browsers won't play video
    if (obj.range) {
      const { offset, length } = obj.range;
      h.set("content-range", `bytes ${offset}-${offset + length - 1}/${obj.size}`);
      h.set("content-length", String(length));
    } else {
      h.set("content-length", String(obj.size));
    }
    return new Response(obj.body, { status: obj.range ? 206 : 200, headers: h });
  }

  if (r === "me") return json({ admin });

  if (r === "login" && m === "POST") {
    const { user, password } = await request.json();
    if (user !== env.ADMIN_USER || (await sha256(password)) !== env.ADMIN_PASS_SHA256)
      return json({ error: "Wrong user ID or password" }, 401);
    const id = rnd(40);
    await env.DB.prepare("INSERT INTO sessions (id,expires) VALUES (?,?)").bind(id, Date.now() + 7 * 864e5).run();
    return json({ ok: true }, 200, { "set-cookie": `sid=${id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800` });
  }
  if (r === "logout") {
    await env.DB.prepare("DELETE FROM sessions WHERE id=?").bind(sid(request) || "").run();
    return json({ ok: true }, 200, { "set-cookie": "sid=; Path=/; Max-Age=0" });
  }

  // Public projects for the slider and portfolio (customer names never leave the server)
  if (r === "projects") {
    const { results } = await env.DB.prepare("SELECT * FROM projects WHERE visibility='public' ORDER BY date DESC").all();
    const out = [];
    for (const row of results) {
      const x = toProject(row);
      x.photos = await photosFor(env, x.id, x.photos);
      const { customer, ...rest } = x;
      out.push(withUrls(rest, "v=1"));
    }
    return json(out);
  }

  // Customer private gallery via share link
  if (p[0] === "share" && p[1]) {
    const row = await env.DB.prepare(`SELECT p.* FROM shares s JOIN projects p ON p.id=s.project_id
      WHERE s.token=? AND (s.expires IS NULL OR s.expires>?)`).bind(p[1], Date.now()).first();
    if (!row) return json({ error: "This link has expired or was revoked." }, 404);
    const proj = toProject(row);
    proj.photos = await photosFor(env, proj.id, proj.photos);
    return json(withUrls(proj, `t=${p[1]}`));
  }

  if (p[0] === "admin") {
    if (!admin) return json({ error: "Please log in" }, 401);

    if (r === "admin/projects") {
      const { results } = await env.DB.prepare("SELECT * FROM projects ORDER BY updated DESC").all();
      return json(results.map(toProject));
    }

    if (r === "admin/project" && m === "POST") {
      const x = await request.json();
      await env.DB.prepare(`INSERT INTO projects (id,name,customer,category,date,location,description,visibility,slide,photos,updated)
        VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, customer=excluded.customer,
        category=excluded.category, date=excluded.date, location=excluded.location, description=excluded.description,
        visibility=excluded.visibility, slide=excluded.slide, photos=excluded.photos, updated=excluded.updated`)
        .bind(x.id, x.name, x.customer, x.category, x.date, x.location, x.description, x.visibility,
          x.slide ? 1 : 0, JSON.stringify(x.photos), Date.now()).run();
      return json({ ok: true });
    }

    // One file per request (keep under about 100MB; bigger files go through Cyberduck/rclone to R2)
    if (r === "admin/upload" && m === "POST") {
      const pid = url.searchParams.get("pid");
      if (!/^[\w-]+$/.test(pid || "")) return json({ error: "Bad project id" }, 400);
      const ext = (url.searchParams.get("ext") || "jpg").replace(/[^\w]/g, "");
      const key = `${pid}/${rnd(16)}.${ext}`;
      await env.PHOTOS.put(key, request.body, {
        httpMetadata: { contentType: request.headers.get("content-type") || "application/octet-stream" },
      });
      return json({ key });
    }

    if (r === "admin/share" && m === "POST") {
      const { id, days } = await request.json();
      const token = rnd(32);
      await env.DB.prepare("INSERT INTO shares (token,project_id,expires) VALUES (?,?,?)")
        .bind(token, id, days ? Date.now() + days * 864e5 : null).run();
      return json({ url: `${url.origin}/share/${token}` });
    }

    if (p[1] === "share" && p[2] && m === "DELETE") {
      await env.DB.prepare("DELETE FROM shares WHERE token=?").bind(p[2]).run();
      return json({ ok: true });
    }

    if (p[1] === "project" && p[2] && m === "DELETE") {
      let cursor;
      do {
        const list = await env.PHOTOS.list({ prefix: p[2] + "/", cursor });
        if (list.objects.length) await env.PHOTOS.delete(list.objects.map(o => o.key));
        cursor = list.truncated ? list.cursor : undefined;
      } while (cursor);
      await env.DB.batch([
        env.DB.prepare("DELETE FROM shares WHERE project_id=?").bind(p[2]),
        env.DB.prepare("DELETE FROM projects WHERE id=?").bind(p[2]),
      ]);
      return json({ ok: true });
    }
  }

  return json({ error: "Not found" }, 404);
}
