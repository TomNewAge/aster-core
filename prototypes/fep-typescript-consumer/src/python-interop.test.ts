import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { FepClient } from "./client.js";
import { runConformance } from "./conformance.js";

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
    "import sys; sys.path.insert(0, sys.argv[1]); from store import RecordStore; import json; s=RecordStore(sys.argv[2]); r=json.loads(sys.argv[3]); s.put('interop-001', r); r2=dict(r); r2['id']='https://python.example.test/records/need/interop-002'; s.put('interop-002', r2); r3=dict(r); r3['id']='https://python.example.test/records/need/interop-003'; s.put('interop-003', r3)",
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
  assert.equal(listing.items.length, 3);
  assert.equal(listing.items[0].key, "interop-001");

  const changes = await client.listChanges({ limit: 2 });
  assert.equal(changes.items.length, 2);
  assert.equal(changes.items[0].operation, "upsert");
  assert.ok(changes.next_cursor);
  const resumedChanges = await client.listChanges({ limit: 2, cursor: changes.next_cursor! });
  assert.equal(resumedChanges.items.length, 1);
  assert.ok(resumedChanges.items[0].sequence > changes.items[1].sequence);
  assert.equal(typeof resumedChanges.checkpoint, "string");
  const retrieved = await client.getRecord("interop-001");
  assert.equal(retrieved.record?.title, fixture.title);
  assert.equal(retrieved.record?.publisher.name, "Python Participant");
  assert.ok(retrieved.etag);

  const unchanged = await client.getRecord("interop-001", retrieved.etag);
  assert.equal(unchanged.notModified, true);

  const restricted = { ...fixture, id: "https://python.example.test/records/need/restricted", visibility: "restricted" };
  const restrictedSeed = spawnSync("python", ["-c",
    "import sys; sys.path.insert(0, sys.argv[1]); from store import RecordStore; import json; RecordStore(sys.argv[2]).put('restricted-vector', json.loads(sys.argv[3]))",
    pythonProject, database, JSON.stringify(restricted)
  ], { encoding: "utf8" });
  assert.equal(restrictedSeed.status, 0, restrictedSeed.stderr || restrictedSeed.stdout);

  const vectorPath = join(repoRoot, "tests", "fep-vectors", "protocol-cases.json");
  const protocolVectors = JSON.parse(await readFile(vectorPath, "utf8")) as {
    cases: Array<{ case_id: string; path: string; expected_status: number; expected_error_code?: string }>;
  };
  for (const vector of protocolVectors.cases) {
    const response = await fetch(origin + vector.path);
    assert.equal(response.status, vector.expected_status, vector.case_id);
    if (vector.expected_error_code) {
      const body = await response.json() as { error?: { code?: string } };
      assert.equal(body.error?.code, vector.expected_error_code, vector.case_id);
    }
  }

  const report = await runConformance(origin, { allowLoopbackHttp: true });
  assert.equal(report.summary.failed, 0, JSON.stringify(report.checks.filter((item) => item.status === "fail")));
  assert.ok(report.checks.some((item) => item.id === "pagination.cursor_walk" && item.status === "pass"),
    "conformance harness should walk multiple pages");
  assert.ok(report.checks.some((item) => item.id === "errors.malformed_cursor_400" && item.status === "pass"));
  assert.ok(report.checks.some((item) => item.id === "errors.invalid_key_400" && item.status === "pass"));
});
