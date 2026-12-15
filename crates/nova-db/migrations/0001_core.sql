CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, schema_ver INTEGER NOT NULL DEFAULT 1);
CREATE TABLE conversations(
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL, updated INTEGER NOT NULL,
  archived INTEGER NOT NULL DEFAULT 0, private INTEGER NOT NULL DEFAULT 0);
CREATE TABLE messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conv_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK(role IN ('user','assistant','system','tool')),
  content TEXT NOT NULL DEFAULT '', reasoning TEXT, mode TEXT, model_id INTEGER,
  partial INTEGER NOT NULL DEFAULT 0, tokens_in INTEGER, tokens_out INTEGER, tps REAL,
  created INTEGER NOT NULL);
CREATE INDEX idx_messages_conv ON messages(conv_id, id);
CREATE VIRTUAL TABLE messages_fts USING fts5(content, content='messages', content_rowid='id');
CREATE TRIGGER messages_ai AFTER INSERT ON messages BEGIN
  INSERT INTO messages_fts(rowid, content) VALUES (new.id, new.content); END;
CREATE TRIGGER messages_ad AFTER DELETE ON messages BEGIN
  INSERT INTO messages_fts(messages_fts, rowid, content) VALUES('delete', old.id, old.content); END;
CREATE TRIGGER messages_au AFTER UPDATE OF content ON messages BEGIN
  INSERT INTO messages_fts(messages_fts, rowid, content) VALUES('delete', old.id, old.content);
  INSERT INTO messages_fts(rowid, content) VALUES (new.id, new.content); END;
CREATE TABLE models(
  id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL UNIQUE, managed INTEGER NOT NULL DEFAULT 0,
  size INTEGER NOT NULL, mtime INTEGER NOT NULL, sha256 TEXT, arch TEXT, params INTEGER, quant TEXT,
  ctx_train INTEGER, meta_json TEXT NOT NULL DEFAULT '{}', profile_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE engines(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT NOT NULL, tier TEXT NOT NULL, path TEXT NOT NULL,
  sha256 TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'ready',
  UNIQUE(tag, tier));
