import test from "node:test";
import assert from "node:assert/strict";
import { parsePort } from "../src/config.mjs";

test("parsePort accepts a valid decimal TCP port", () => {
  assert.equal(parsePort("3000"), 3000);
  assert.equal(parsePort("65535"), 65535);
});

test("parsePort rejects malformed values", () => {
  for (const value of ["", " 3000", "3000 ", "3000abc", "3e3", "-1", "+3000"]) {
    assert.throws(() => parsePort(value), /PORT/);
  }
});

test("parsePort rejects values outside the TCP port range", () => {
  for (const value of ["0", "65536", "999999999999999999999"]) {
    assert.throws(() => parsePort(value), /PORT/);
  }
});
