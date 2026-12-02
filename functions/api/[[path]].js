const json = (d, s = 200, h = {}) =>
  new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", ...h } });
const rnd = (n = 32) => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(36)).join("").slice(0, n);
const sha256 = async s => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))]
  .map(b => b.toString(16).padStart(2, "0")).join("");
const sid = req => (req.headers.get("cookie") || "").match(/(?:^|;\s*)sid=(\w+)/)?.[1];
const toProject = r => ({ ...r, slide: !!r.slide, photos: JSON.parse(r.photos || "[]") });

// Folder names come from project names; remove characters that are unsafe in paths
const safeName = s => (s || "").replace(/[\/\\?#%*:|"<>]/g, "-").replace(/\s+/g, " ").trim().slice(0, 80);

// Gallery links use a short hash of each file's storage key, never the file name
const fileId = async key => (await sha256(key)).slice(0, 24);

// File extension, kept in the URL so the browser and front end know if a file is a photo or video
const fileExt = key => (key.split(".").pop() || "bin").toLowerCase().replace(/[^\w]/g, "");

// Folder for a project: its own name (new projects) or its ID (projects created before this change)
const folderOf = row => row.folder || row.id;

async function uniqueFolder(env, name, id) {
  const base = safeName(name) || id;
  const clash = await env.DB.prepare("SELECT 1 FROM projects WHERE folder=? AND id!=?").bind(base, id).first();
  return clash ? `${base} ${id.slice(-5)}` : base;
}

async function listKeys(env, prefix) {
  const keys = [];
  let cursor;
  do {
    const l = await env.PHOTOS.list({ prefix, cursor });
    keys.push(...l.objects.map(o => o.key));
    cursor = l.truncated ? l.cursor : undefined;
  } while (cursor);
  return keys;
}

// Builds a project with every file currently in its folder
async function galleryOf(env, row, q) {
  const keys = await listKeys(env, folderOf(row) + "/");
  const photos = [];
  for (const k of keys) photos.push(`/api/media/${row.id}/${await fileId(k)}.${fileExt(k)}${q ? "?" + q : ""}`);
  return { ...toProject(row), photos };
}

async function findKey(env, row, id) {
  for (const k of await listKeys(env, folderOf(row) + "/")) if ((await fileId(k)) === id) return k;
  return null;
}

const types = {
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp", gif: "image/gif",
  mp4: "video/mp4", m4v: "video/mp4", webm: "video/webm", mov: "video/quicktime",
  pdf: "application/pdf", zip: "application/zip",
};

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

  // Files from R2: /api/media/<project-id>/<file-code>.<ext>  (older links without the extension still work)
  if (p[0] === "media") {
    const pid = p[1];
    const fid = (p[2] || "").split(".")[0];
    const row = pid && fid && await env.DB.prepare("SELECT id, visibility, folder FROM projects WHERE id=?").bind(pid).first();
    if (!row) return json({ error: "Not found" }, 404);
    const t = url.searchParams.get("t");
    const ok = row.visibility === "public" || admin || (t && await env.DB.prepare(
      "SELECT 1 FROM shares WHERE token=? AND project_id=? AND (expires IS NULL OR expires>?)")
      .bind(t, pid, Date.now()).first());
    if (!ok) return json({ error: "Forbidden" }, 403);
    const key = await findKey(env, row, fid);
    if (!key) return json({ error: "Not found" }, 404);
    const obj = await env.PHOTOS.get(key, { range: request.headers });
    if (!obj) return json({ error: "Not found" }, 404);

    const name = key.split("/").pop();
    const ext = fileExt(key);
    const h = new Headers();
    obj.writeHttpMetadata(h);
    if (!h.get("content-type")) h.set("content-type", types[ext] || "application/octet-stream");
    h.set("etag", obj.httpEtag);
    h.set("accept-ranges", "bytes");
    h.set("cache-control", row.visibility === "public" ? "public, max-age=86400" : "private, no-store");
    const isMedia = !!types[ext] && (ext.startsWith("j") || ext === "png" || ext === "webp" || ext === "gif" || ext.startsWith("mp4") || ext === "m4v" || ext === "webm" || ext === "mov");
    // Photos and videos show inline; everything else downloads. ?dl=1 forces a download.
    if (url.searchParams.has("dl") || !isMedia)
      h.set("content-disposition", `attachment; filename*=UTF-8''${encodeURIComponent(name)}`);
    h.set("x-content-type-options", "nosniff");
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

  // Public projects for the slider and portfolio (customer names and folder names never leave the server)
  if (r === "projects") {
    const { results } = await env.DB.prepare("SELECT * FROM projects WHERE visibility='public' ORDER BY date DESC").all();
    const out = [];
    for (const row of results) {
      const { customer, folder, ...x } = await galleryOf(env, row, "v=1");
      out.push(x);
    }
    return json(out);
  }

  // Customer private gallery via share link
  if (p[0] === "share" && p[1]) {
    const row = await env.DB.prepare(`SELECT p.* FROM shares s JOIN projects p ON p.id=s.project_id
      WHERE s.token=? AND (s.expires IS NULL OR s.expires>?)`).bind(p[1], Date.now()).first();
    if (!row) return json({ error: "This link has expired or was revoked." }, 404);
    const { folder, ...x } = await galleryOf(env, row, `t=${p[1]}`);
    return json(x);
  }

  if (p[0] === "admin") {
    if (!admin) return json({ error: "Please log in" }, 401);

    if (r === "admin/projects") {
      const { results } = await env.DB.prepare("SELECT * FROM projects ORDER BY updated DESC").all();
      const out = [];
      for (const row of results) out.push(await galleryOf(env, row, ""));
      return json(out);
    }

    if (r === "admin/project" && m === "POST") {
      const x = await request.json();
      const existing = await env.DB.prepare("SELECT id FROM projects WHERE id=?").bind(x.id).first();
      // New projects get a folder named after the project; existing projects keep their folder
      const folder = existing ? null : await uniqueFolder(env, x.name, x.id);
      await env.DB.prepare(`INSERT INTO projects (id,name,customer,category,date,location,description,visibility,slide,photos,folder,updated)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, customer=excluded.customer,
        category=excluded.category, date=excluded.date, location=excluded.location, description=excluded.description,
        visibility=excluded.visibility, slide=excluded.slide, photos=excluded.photos, updated=excluded.updated`)
        .bind(x.id, x.name, x.customer, x.category, x.date, x.location, x.description, x.visibility,
          x.slide ? 1 : 0, JSON.stringify(x.photos || []), folder, Date.now()).run();
      return json({ ok: true, folder: folder || (existing ? "(unchanged)" : x.id) });
    }

    // One file per request (keep under about 100MB; bigger files go through Cyberduck to the project folder)
    if (r === "admin/upload" && m === "POST") {
      const pid = url.searchParams.get("pid");
      if (!/^[\w-]+$/.test(pid || "")) return json({ error: "Bad project id" }, 400);
      const row = await env.DB.prepare("SELECT id, folder FROM projects WHERE id=?").bind(pid).first();
      if (!row) return json({ error: "Save the project first, then upload" }, 400);
      const ext = (url.searchParams.get("ext") || "jpg").replace(/[^\w]/g, "").toLowerCase();
      const key = `${folderOf(row)}/${rnd(16)}.${ext}`;
      await env.PHOTOS.put(key, request.body, {
        httpMetadata: { contentType: request.headers.get("content-type") || types[ext] || "application/octet-stream" },
      });
      return json({ key, url: `/api/media/${row.id}/${await fileId(key)}.${ext}` });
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
      const row = await env.DB.prepare("SELECT id, folder FROM projects WHERE id=?").bind(p[2]).first();
      const prefix = (row ? folderOf(row) : p[2]) + "/";
      let cursor;
      do {
        const list = await env.PHOTOS.list({ prefix, cursor });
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
