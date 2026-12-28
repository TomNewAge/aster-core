import { backup, DatabaseSync } from "node:sqlite";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

function integrity(path: string): void {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const rows = db.prepare("PRAGMA integrity_check").all() as Array<{ integrity_check: string }>;
    if (rows.length !== 1 || rows[0].integrity_check !== "ok")
      throw new Error("SQLite integrity check failed: " + JSON.stringify(rows));
  } finally { db.close(); }
}
async function main(): Promise<void> {
  const [command, sourceArg, destinationArg] = process.argv.slice(2);
  if (!["backup", "restore", "check"].includes(command ?? "") || !sourceArg ||
      (command !== "check" && !destinationArg))
    throw new Error("usage: node peer-audit-sqlite-ops.js backup <live.db> <backup.db> | restore <backup.db> <new-live.db> | check <db>");
  const source = resolve(sourceArg);
  if (!existsSync(source)) throw new Error("source database does not exist");
  if (command === "check") { integrity(source); process.stdout.write("integrity_check=ok\\n"); return; }
  const destination = resolve(destinationArg);
  if (existsSync(destination)) throw new Error("destination already exists; refusing to overwrite");
  mkdirSync(dirname(destination), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(source, { readOnly: true });
  try { await backup(db, destination, { rate: 100 }); } finally { db.close(); }
  integrity(destination);
  process.stdout.write(JSON.stringify({ operation: command, source, destination, integrity: "ok" }) + "\\n");
}
main().catch(error => { process.stderr.write(String(error instanceof Error ? error.message : error) + "\\n"); process.exitCode = 1; });
