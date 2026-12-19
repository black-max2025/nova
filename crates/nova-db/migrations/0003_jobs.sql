-- Durable operations: an approved, immutable manifest plus per-item checkpoints (resume after restart/reboot).
CREATE TABLE IF NOT EXISTS jobs(
  op_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  state TEXT NOT NULL,            -- running | done | cancelled | failed
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  total INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS job_items(
  op_id TEXT NOT NULL REFERENCES jobs(op_id) ON DELETE CASCADE,
  idx INTEGER NOT NULL,
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  state TEXT NOT NULL,            -- pending | done | skipped | failed | undone
  reason TEXT NOT NULL DEFAULT '',
  updated INTEGER NOT NULL,
  PRIMARY KEY(op_id, idx)
);
