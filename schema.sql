CREATE TABLE projects (id TEXT PRIMARY KEY, name TEXT, customer TEXT, category TEXT, date TEXT,
  location TEXT, description TEXT, visibility TEXT DEFAULT 'private', slide INTEGER DEFAULT 1,
  photos TEXT DEFAULT '[]', updated INTEGER);
CREATE TABLE shares (token TEXT PRIMARY KEY, project_id TEXT, expires INTEGER);
CREATE TABLE sessions (id TEXT PRIMARY KEY, expires INTEGER);
