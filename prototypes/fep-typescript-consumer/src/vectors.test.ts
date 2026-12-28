import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";

interface RecordVector {
  case_id: string;
  description: string;
  record: { type: string; details: Record<string, unknown>; [key: string]: unknown };
}

async function loadVectors<T>(name: string): Promise<T> {
  const path = resolve(process.cwd(), "..", "..", "tests", "fep-vectors", name);
  return JSON.parse(await readFile(path, "utf8")) as T;
}

test("shared valid vectors cover all four FEP record types", async () => {
  const suite = await loadVectors<{ records: RecordVector[] }>("valid-records.json");
  assert.equal(suite.records.length, 4);
  assert.deepEqual(
    suite.records.map((item) => item.record.type).sort(),
    ["initiative", "need", "offer", "resource"],
  );
  for (const vector of suite.records) {
    assert.ok(vector.case_id.startsWith("valid-"));
    assert.equal(typeof vector.record.details, "object");
    assert.ok(vector.record.id);
    assert.ok(vector.record.publisher);
  }
});

test("shared invalid vectors have stable identifiers and expected failure categories", async () => {
  const suite = await loadVectors<{ records: Array<{ case_id: string; expected_error: string; record: unknown }> }>(
    "invalid-records.json",
  );
  assert.ok(suite.records.length >= 5);
  assert.equal(new Set(suite.records.map((item) => item.case_id)).size, suite.records.length);
  for (const vector of suite.records) {
    assert.ok(vector.case_id.startsWith("invalid-"));
    assert.ok(vector.expected_error.length > 0);
    assert.ok(vector.record);
  }
});

test("shared protocol vectors declare HTTP expectations", async () => {
  const suite = await loadVectors<{ cases: Array<{ case_id: string; method: string; path: string; expected_status: number }> }>(
    "protocol-cases.json",
  );
  assert.ok(suite.cases.length >= 4);
  for (const vector of suite.cases) {
    assert.equal(vector.method, "GET");
    assert.ok(vector.path.startsWith("/"));
    assert.ok([400, 404].includes(vector.expected_status));
  }
});
