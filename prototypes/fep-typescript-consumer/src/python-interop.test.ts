import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { FepClient } from "./client.js";

const repoRoot = resolve(process.cwd(), "../..");
const pythonProject = join(repoRoot, "prototypes", "fep-reference");

async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolveListen) => probe.listen(0, "127.0.0.1", resolveListen));
  const address = probe.address();
  assert.ok(address && typeof address === "object");
  const port = address.port;
  await new Promise<void>((resolveClose, reject) =>
    probe.close((error) => error ? reject(error) : resolveClose())
  );
  return port;
}

test("TypeScript consumer interoperates with the independent Python FEP reference server", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "aster-fep-interop-"));
  const database = join(directory, "participant.sqlite");
  const port = await freePort();
  const origin = `http://127.0.0.1:${port}`;
  const fixture = {
    schema_version: "0.1",
    id: "https://python.example.test/records/need/interop-001",
    type: "need",
    publisher: {
      id: "https://python.example.test/organisation",
      name: "Python Participant"
    },
    title: "Seeking photography mentors",
    summary: "A synthetic cross-language interoperability record.",
    language: "en",
    status: "active",
    visibility: "public",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    revision: 1,
    details: {
      category: "skills",
      priority: "normal",
      fulfillment_mode: "volunteer",
      accepts_partial_fulfillment: true
    }
  };

  const seed = spawnSync("python", ["-c",
    "import sys; sys.path.insert(0, sys.argv[1]); from store import RecordStore; import json; s=RecordStore(sys.argv[2]); s.put('interop-001', json.loads(sys.argv[3]))",
    pythonProject, database, JSON.stringify(fixture)
  ], { encoding: "utf8" });
  assert.equal(seed.status, 0, seed.stderr || seed.stdout);

  const server: ChildProcess = spawn("python", [
    join(pythonProject, "server.py"),
    "--db", database,
    "--participant-id", "https://python.example.test/organisation",
    "--participant-name", "Python Participant",
    "--origin", origin,
    "--port", String(port)
  ], { cwd: pythonProject, stdio: "ignore" });

  t.after(async () => {
    server.kill("SIGTERM");
    await rm(directory, { recursive: true, force: true });
  });

  let ready = false;
  for (let attempt = 0; attempt < 50; attempt++) {
    if (server.exitCode !== null) break;
    try {
      const response = await fetch(origin + "/.well-known/humanity-federation");
      if (response.ok) { ready = true; break; }
    } catch { /* wait for the local reference server */ }
    await delay(100);
  }
  assert.equal(ready, true, "Python FEP server did not start");

  const client = new FepClient(origin, true);
  const discovery = await client.discover();
  assert.equal(discovery.participant.name, "Python Participant");

  const listing = await client.listRecords({ type: "need", limit: 25 });
  assert.equal(listing.items.length, 1);
  assert.equal(listing.items[0].key, "interop-001");

  const retrieved = await client.getRecord("interop-001");
  assert.equal(retrieved.record?.title, fixture.title);
  assert.equal(retrieved.record?.publisher.name, "Python Participant");
  assert.ok(retrieved.etag);

  const unchanged = await client.getRecord("interop-001", retrieved.etag);
  assert.equal(unchanged.notModified, true);
});
