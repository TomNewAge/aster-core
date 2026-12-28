import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { FepClient, FepError } from "./client.js";
import { FepPublisherClient } from "./publisher.js";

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

test("TypeScript publisher uses the optional Python reference extension; FEP read client sees changes", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "aster-fep-publisher-"));
  const database = join(directory, "participant.sqlite");
  const port = await freePort();
  const origin = `http://127.0.0.1:${port}`;
  const token = "local-test-token-with-at-least-32-characters";
  const participantId = "https://typescript.example.test/organisation";
  const fixture = {
    schema_version: "0.1",
    id: "https://typescript.example.test/records/need/publisher-001",
    type: "need",
    publisher: { id: participantId, name: "TypeScript Participant" },
    title: "Seeking photography mentors",
    summary: "A synthetic publisher interoperability record.",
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
    "import sys; sys.path.insert(0, sys.argv[1]); from store import RecordStore; RecordStore(sys.argv[2])",
    pythonProject, database
  ], { encoding: "utf8" });
  assert.equal(seed.status, 0, seed.stderr || seed.stdout);

  const server: ChildProcess = spawn("python", [
    join(pythonProject, "server.py"),
    "--db", database,
    "--participant-id", participantId,
    "--participant-name", "TypeScript Participant",
    "--origin", origin,
    "--port", String(port)
  ], { cwd: pythonProject, stdio: "ignore", env: { ...process.env, ASTER_PUBLISHER_TOKEN: token } });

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
    } catch { /* wait for local server */ }
    await delay(100);
  }
  assert.equal(ready, true, "Python FEP server did not start");

  const publisher = new FepPublisherClient(origin, token, true);
  const reader = new FepClient(origin, true);

  const created = await publisher.create(fixture);
  assert.ok(created.key);
  assert.equal(created.record.title, fixture.title);

  await reader.discover();
  const initial = await reader.getRecord(created.key);
  assert.equal(initial.record?.title, fixture.title);
  assert.ok(initial.etag);

  const updatedFixture = { ...fixture, title: "Updated photography mentor need" };
  const updated = await publisher.update(created.key, updatedFixture, 1);
  assert.equal(updated.record.revision, 2);
  const refreshed = await reader.getRecord(created.key);
  assert.equal(refreshed.record?.title, updatedFixture.title);
  assert.notEqual(refreshed.etag, initial.etag);

  await assert.rejects(() => publisher.update(created.key, updatedFixture, 1),
    (error: unknown) => error instanceof FepError && error.status === 412);

  const withdrawn = await publisher.withdraw(created.key, 2);
  assert.equal(withdrawn.status, "withdrawn");
  assert.equal(withdrawn.revision, 3);
  const finalRecord = await reader.getRecord(created.key);
  assert.equal(finalRecord.record?.status, "withdrawn");
  assert.equal(finalRecord.record?.revision, 3);
  const publicListing = await reader.listRecords();
  assert.ok(!publicListing.items.some((item) => item.key === created.key),
    "logically withdrawn records must disappear from public discovery listings");
});
