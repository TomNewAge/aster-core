import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync, backup } from "node:sqlite";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("online SQLite backup restores a consistent independent database", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aster-receipt-backup-"));
  const live = join(dir, "operator-live.sqlite"), snapshot = join(dir, "operator-backup.sqlite"),
    restored = join(dir, "operator-restored.sqlite");
  const source = new DatabaseSync(live);
  try {
    source.exec("PRAGMA journal_mode=WAL; CREATE TABLE receipts(id INTEGER PRIMARY KEY, digest TEXT NOT NULL); INSERT INTO receipts(digest) VALUES ('trusted-head-a');");
    await backup(source, snapshot, { rate: 1 });
    source.exec("INSERT INTO receipts(digest) VALUES ('later-head-b');");
    const backupDb = new DatabaseSync(snapshot, { readOnly: true });
    try { await backup(backupDb, restored, { rate: 1 }); } finally { backupDb.close(); }
    assert.equal(existsSync(restored), true);
    const recovered = new DatabaseSync(restored, { readOnly: true });
    try {
      const rows = recovered.prepare("SELECT digest FROM receipts ORDER BY id").all() as Array<{ digest: string }>;
      assert.equal(rows.length, 1);
      assert.equal(rows[0].digest, "trusted-head-a");
      const integrity = recovered.prepare("PRAGMA integrity_check").get() as { integrity_check: string };\n      assert.equal(integrity.integrity_check, "ok");
    } finally { recovered.close(); }
  } finally { source.close(); rmSync(dir, { recursive: true, force: true }); }
});
