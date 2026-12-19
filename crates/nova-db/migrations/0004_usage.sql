-- Usage evidence NOVA itself observed, and paths the user pinned/protected.
CREATE TABLE IF NOT EXISTS usage_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  path TEXT NOT NULL,
  ts INTEGER NOT NULL,
  source TEXT NOT NULL          -- read_text_file | chat_attachment | ...
);
CREATE INDEX IF NOT EXISTS usage_events_path ON usage_events(path, ts);
CREATE TABLE IF NOT EXISTS pins(
  path TEXT PRIMARY KEY,
  created INTEGER NOT NULL
);
