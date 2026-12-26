import test from "node:test";
import assert from "node:assert/strict";
import { classifyIpAddress, createPinnedLookup } from "./network-policy.mjs";

test("accepts representative public IPv4 addresses", () => {
  for (const address of ["1.1.1.1", "8.8.8.8", "93.184.216.34"]) {
    assert.equal(classifyIpAddress(address).public, true, address);
  }
});

test("rejects private, loopback, link-local, shared, documentation and reserved IPv4", () => {
  for (const address of [
    "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.1.1",
    "172.16.0.1", "192.0.0.8", "192.0.2.1", "192.168.1.1",
    "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1"
  ]) assert.equal(classifyIpAddress(address).public, false, address);
});

test("accepts IPv6 global unicast and rejects local, mapped, multicast and special-use ranges", () => {
  for (const address of ["2606:4700:4700::1111", "2001:4860:4860::8888"]) {
    assert.equal(classifyIpAddress(address).public, true, address);
  }
  for (const address of [
    "::", "::1", "::ffff:192.0.2.1", "fc00::1", "fd00::1", "fe80::1",
    "ff02::1", "2001:db8::1", "2002:c000:0201::1", "3fff::1"
  ]) assert.equal(classifyIpAddress(address).public, false, address);
});

test("rejects invalid addresses", () => {
  assert.equal(classifyIpAddress("not-an-ip").public, false);
  assert.equal(classifyIpAddress("999.1.1.1").public, false);
});

test("rejects a mixed public and private DNS answer set", () => {
  assert.throws(() => createPinnedLookup("node.example", ["1.1.1.1", "127.0.0.1"]), /dns_answer_not_public/);
});

test("pins vetted DNS answers and supports Node lookup all mode", () => {
  const lookup = createPinnedLookup("node.example", [
    { address: "1.1.1.1", family: 4 },
    { address: "2606:4700:4700::1111", family: 6 },
    { address: "1.1.1.1", family: 4 }
  ]);
  lookup("node.example", {}, (error, address, family) => {
    assert.equal(error, null);
    assert.equal(address, "1.1.1.1");
    assert.equal(family, 4);
  });
  lookup("node.example", { all: true }, (error, addresses) => {
    assert.equal(error, null);
    assert.deepEqual(addresses, [
      { address: "1.1.1.1", family: 4 },
      { address: "2606:4700:4700::1111", family: 6 }
    ]);
  });
});

test("rejects hostname mismatch and empty DNS answer sets", () => {
  const lookup = createPinnedLookup("node.example", ["1.1.1.1"]);
  lookup("attacker.example", {}, error => assert.match(error.message, /dns_hostname_mismatch/));
  assert.throws(() => createPinnedLookup("node.example", []), /dns_no_addresses/);
});

import { createPinnedHttpsFetch } from "./network-policy.mjs";

test("pinned HTTPS adapter rejects unsafe DNS answers before opening a socket", async () => {
  let socketCalls = 0;
  const fetchPinned = createPinnedHttpsFetch({
    resolveDns: async () => ["1.1.1.1", "127.0.0.1"],
    requestImpl: () => { socketCalls++; throw new Error("must_not_connect"); }
  });
  await assert.rejects(fetchPinned("https://node.example/keys"), /dns_answer_not_public/);
  assert.equal(socketCalls, 0);
});

test("pinned HTTPS adapter requires HTTPS before DNS resolution", async () => {
  let dnsCalls = 0;
  const fetchPinned = createPinnedHttpsFetch({
    resolveDns: async () => { dnsCalls++; return ["1.1.1.1"]; },
    requestImpl: () => { throw new Error("must_not_connect"); }
  });
  await assert.rejects(fetchPinned("http://node.example/keys"), /https_required/);
  assert.equal(dnsCalls, 0);
});

import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";

test("pinned HTTPS adapter passes vetted lookup and preserves TLS hostname verification", async () => {
  let dnsCalls = 0;
  let capturedOptions;
  const fetchPinned = createPinnedHttpsFetch({
    resolveDns: async hostname => {
      dnsCalls++;
      assert.equal(hostname, "node.example");
      return ["1.1.1.1"];
    },
    requestImpl: (_url, options, callback) => {
      capturedOptions = options;
      const req = new EventEmitter();
      req.end = () => {
        const res = new PassThrough();
        res.statusCode = 200;
        res.headers = { "content-type": "application/json" };
        callback(res);
        res.end('{"ok":true}');
      };
      req.destroy = error => req.emit("error", error);
      return req;
    }
  });

  const response = await fetchPinned("https://node.example/keys");
  assert.equal(response.status, 200);
  assert.equal(await new Response(response.body).text(), '{"ok":true}');
  assert.equal(dnsCalls, 1);
  assert.equal(capturedOptions.servername, "node.example");
  assert.equal(capturedOptions.rejectUnauthorized, true);
  capturedOptions.lookup("node.example", {}, (error, address, family) => {
    assert.equal(error, null);
    assert.equal(address, "1.1.1.1");
    assert.equal(family, 4);
  });
  capturedOptions.lookup("attacker.example", {}, error => assert.match(error.message, /dns_hostname_mismatch/));
});

test("pinned HTTPS adapter aborts an in-flight request when its signal is cancelled", async () => {
  let destroyed = false;
  const fetchPinned = createPinnedHttpsFetch({
    resolveDns: async () => ["1.1.1.1"],
    requestImpl: () => {
      const req = new EventEmitter();
      req.end = () => {};
      req.destroy = () => { destroyed = true; req.emit("error", new Error("request_aborted")); };
      return req;
    }
  });
  const controller = new AbortController();
  const pending = fetchPinned("https://node.example/keys", { signal: controller.signal });
  await new Promise(resolve => setImmediate(resolve));
  controller.abort();
  await assert.rejects(pending, /request_aborted/);
  assert.equal(destroyed, true);
});

test("pinned HTTPS adapter rejects a DNS hostname mismatch before request creation", async () => {
  let requestCalls = 0;
  const fetchPinned = createPinnedHttpsFetch({
    resolveDns: async () => ["1.1.1.1"],
    requestImpl: (_url, options) => {
      requestCalls++;
      options.lookup("attacker.example", {}, error => assert.match(error.message, /dns_hostname_mismatch/));
      throw new Error("stop_after_lookup_assertion");
    }
  });
  await assert.rejects(fetchPinned("https://node.example/keys"), /stop_after_lookup_assertion/);
  assert.equal(requestCalls, 1);
});

import { readFile } from "node:fs/promises";
import { request as realHttpsRequest, createServer } from "node:https";

test("pinned HTTPS adapter completes a real TLS exchange with a trusted test certificate", {
  skip: !process.env.FEP_TEST_TLS_CERT || !process.env.FEP_TEST_TLS_KEY
}, async () => {
  const cert = await readFile(process.env.FEP_TEST_TLS_CERT);
  const key = await readFile(process.env.FEP_TEST_TLS_KEY);
  const server = createServer({ cert, key }, (_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"node":"A","transport":"TLS"}');
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  try {
    const fetchPinned = createPinnedHttpsFetch({
      resolveDns: async hostname => {
        assert.equal(hostname, "node.example");
        return ["1.1.1.1"];
      },
      ca: cert,
      // Test-only socket routing: preserve the adapter's vetted lookup
      // assertion, then route the TLS handshake to the local fixture server.
      requestImpl: (url, options, callback) => {
        options.lookup(url.hostname, {}, (error, address, family) => {
          assert.equal(error, null);
          assert.equal(address, "1.1.1.1");
          assert.equal(family, 4);
        });
        return realHttpsRequest(url, {
          ...options,
          port,
          lookup: (_hostname, lookupOptions, done) => lookupOptions?.all
            ? done(null, [{ address: "127.0.0.1", family: 4 }])
            : done(null, "127.0.0.1", 4)
        }, callback);
      }
    });
    const response = await fetchPinned("https://node.example/record");
    assert.equal(response.status, 200);
    assert.deepEqual(await new Response(response.body).json(), {
      node: "A", transport: "TLS"
    });
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test("pinned HTTPS adapter rejects a real TLS certificate hostname mismatch", {
  skip: !process.env.FEP_TEST_TLS_CERT || !process.env.FEP_TEST_TLS_KEY
}, async () => {
  const cert = await readFile(process.env.FEP_TEST_TLS_CERT);
  const key = await readFile(process.env.FEP_TEST_TLS_KEY);
  const server = createServer({ cert, key }, (_req, res) => res.end("should-not-be-trusted"));
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  try {
    const fetchPinned = createPinnedHttpsFetch({
      resolveDns: async () => ["1.1.1.1"],
      ca: cert,
      requestImpl: (url, options, callback) => realHttpsRequest(url, {
        ...options,
        port,
        lookup: (_hostname, _lookupOptions, done) => done(null, "127.0.0.1", 4)
      }, callback)
    });
    await assert.rejects(fetchPinned("https://wrong.example/record"));
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});
