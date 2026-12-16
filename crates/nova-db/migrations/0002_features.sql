CREATE TABLE approved_apps(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, path TEXT NOT NULL UNIQUE, sha256 TEXT NOT NULL, added INTEGER NOT NULL);
CREATE TABLE memory(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'note', text TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'user', created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE VIRTUAL TABLE memory_fts USING fts5(text, tags, content='memory', content_rowid='id', tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER memory_ai AFTER INSERT ON memory BEGIN INSERT INTO memory_fts(rowid,text,tags) VALUES(new.id,new.text,new.tags); END;
CREATE TRIGGER memory_ad AFTER DELETE ON memory BEGIN INSERT INTO memory_fts(memory_fts,rowid,text,tags) VALUES('delete',old.id,old.text,old.tags); END;
CREATE TRIGGER memory_au AFTER UPDATE ON memory BEGIN
  INSERT INTO memory_fts(memory_fts,rowid,text,tags) VALUES('delete',old.id,old.text,old.tags);
  INSERT INTO memory_fts(rowid,text,tags) VALUES(new.id,new.text,new.tags); END;
CREATE TABLE reminders(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', due INTEGER NOT NULL,
  recurrence TEXT NOT NULL DEFAULT 'none', enabled INTEGER NOT NULL DEFAULT 1, last_fired INTEGER, created INTEGER NOT NULL);
CREATE INDEX idx_reminders_due ON reminders(enabled, due);
CREATE TABLE data_tables(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, columns_json TEXT NOT NULL, rows_json TEXT NOT NULL,
  created INTEGER NOT NULL, updated INTEGER NOT NULL);
