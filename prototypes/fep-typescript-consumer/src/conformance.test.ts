import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { runConformance } from "./conformance.js";

test("conformance probe rejects an oversized remote JSON response", async t => {
  const server = createServer((_request, response) => {
    response.setHeader("Content-Type", "application/json; charset=utf-8");
    response.end(JSON.stringify({ padding: "x".repeat(1024 * 1024 + 64) }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address === "object");
  t.after(async () => new Promise<void>((resolve, reject) =>
    server.close(error => error ? reject(error) : resolve())
  ));

  const report = await runConformance(`http://127.0.0.1:${address.port}`, { allowLoopbackHttp: true });
  const failure = report.checks.find(check => check.id === "harness.execution");
  assert.equal(report.summary.failed, 1);
  assert.match(failure?.detail ?? "", /1 MiB conformance limit/);
});
