import { isIP } from "node:net";

const IPV4_DENY = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10],
  ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24],
  ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]
].map(([address, prefix]) => ({ network: ipv4Number(address), prefix }));

function ipv4Number(address) {
  return address.split(".").reduce((value, part) => ((value << 8) | Number(part)) >>> 0, 0);
}

function inIpv4Range(value, network, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((value & mask) >>> 0) === ((network & mask) >>> 0);
}

function expandIpv6(address) {
  let input = address.toLowerCase();
  if (input.includes(".")) {
    const lastColon = input.lastIndexOf(":");
    const ipv4 = input.slice(lastColon + 1);
    if (isIP(ipv4) !== 4) return null;
    const value = ipv4Number(ipv4);
    input = input.slice(0, lastColon + 1) + ((value >>> 16) & 0xffff).toString(16) + ":" + (value & 0xffff).toString(16);
  }
  if ((input.match(/::/g) ?? []).length > 1) return null;
  const halves = input.split("::");
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return null;
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8 || groups.some(group => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups.map(group => Number.parseInt(group, 16));
}

function ipv6Prefix(groups, prefix, networkGroups) {
  const full = Math.floor(prefix / 16);
  const remaining = prefix % 16;
  for (let i = 0; i < full; i++) if (groups[i] !== networkGroups[i]) return false;
  if (remaining === 0) return true;
  const mask = (0xffff << (16 - remaining)) & 0xffff;
  return (groups[full] & mask) === (networkGroups[full] & mask);
}

export function classifyIpAddress(address) {
  if (typeof address !== "string") return { public: false, reason: "invalid_ip" };
  const family = isIP(address);
  if (family === 4) {
    const value = ipv4Number(address);
    const denied = IPV4_DENY.find(range => inIpv4Range(value, range.network, range.prefix));
    return denied
      ? { public: false, family: 4, reason: "non_public_ipv4" }
      : { public: true, family: 4, reason: "public_ipv4" };
  }
  if (family === 6) {
    const groups = expandIpv6(address);
    if (!groups) return { public: false, reason: "invalid_ipv6" };
    // Conservatively allow only IPv6 global-unicast space (2000::/3).
    if (!ipv6Prefix(groups, 3, [0x2000])) return { public: false, family: 6, reason: "non_global_ipv6" };
    if (ipv6Prefix(groups, 32, [0x2001, 0x0db8]) ||
        ipv6Prefix(groups, 23, [0x2001, 0x0000]) ||
        ipv6Prefix(groups, 16, [0x2002]) ||
        ipv6Prefix(groups, 20, [0x3fff])) {
      return { public: false, family: 6, reason: "special_use_ipv6" };
    }
    return { public: true, family: 6, reason: "global_unicast_ipv6" };
  }
  return { public: false, reason: "invalid_ip" };
}

/**
 * Validates every DNS answer and returns a pinned Node.js lookup callback.
 * Mixed public/private answer sets are rejected in full to prevent fallback
 * selection from reaching an untrusted address.
 */
export function createPinnedLookup(expectedHostname, answers) {
  if (typeof expectedHostname !== "string" || !expectedHostname.trim() ||
      expectedHostname !== expectedHostname.trim() || expectedHostname.includes("://")) {
    throw new Error("invalid_expected_hostname");
  }
  const hostname = expectedHostname.toLowerCase().replace(/\.$/, "");
  if (!Array.isArray(answers) || answers.length === 0) throw new Error("dns_no_addresses");
  const seen = new Set();
  const vetted = [];
  for (const answer of answers) {
    const address = typeof answer === "string" ? answer : answer?.address;
    const classification = classifyIpAddress(address);
    if (!classification.public) throw new Error("dns_answer_not_public");
    const key = address.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      vetted.push({ address, family: classification.family });
    }
  }
  return (requestedHostname, options, callback) => {
    const requested = String(requestedHostname).toLowerCase().replace(/\.$/, "");
    if (requested !== hostname) return callback(new Error("dns_hostname_mismatch"));
    if (options?.all) return callback(null, vetted);
    const selected = vetted[0];
    return callback(null, selected.address, selected.family);
  };
}

/**
 * Creates an HTTPS fetch adapter that resolves once, vets the complete answer
 * set, and pins the vetted addresses into the actual TLS socket connection.
 * TLS SNI and certificate hostname verification remain bound to the URL host.
 */
export function createPinnedHttpsFetch({ resolveDns, requestImpl, ca } = {}) {
  if (typeof resolveDns !== "function") throw new Error("resolve_dns_required");
  return async function pinnedHttpsFetch(input, init = {}) {
    const { request: httpsRequest } = await import("node:https");
    const { Readable } = await import("node:stream");
    const request = requestImpl ?? httpsRequest;
    let url;
    try { url = new URL(input); } catch { throw new Error("invalid_https_url"); }
    if (url.protocol !== "https:" || url.username || url.password) {
      throw new Error("https_required");
    }
    const hostname = url.hostname.toLowerCase().replace(/\\.$/, "");
    const answers = await resolveDns(hostname);
    const lookup = createPinnedLookup(hostname, answers);
    return await new Promise((resolve, reject) => {
      const req = request(url, {
        method: init.method ?? "GET",
        headers: init.headers,
        // Node performs TLS verification against the URL hostname; only the
        // socket address lookup is pinned to the vetted answer set.
        servername: hostname,
        rejectUnauthorized: true,
        ...(ca ? { ca } : {}),
        lookup
      }, (res) => {
        const headers = new Headers();
        for (const [name, value] of Object.entries(res.headers)) {
          if (Array.isArray(value)) headers.set(name, value.join(", "));
          else if (value !== undefined) headers.set(name, String(value));
        }
        resolve({
          status: res.statusCode ?? 0,
          ok: (res.statusCode ?? 0) >= 200 && (res.statusCode ?? 0) < 300,
          headers,
          body: Readable.toWeb(res)
        });
      });
      const onAbort = () => req.destroy(new Error("request_aborted"));
      if (init.signal?.aborted) return onAbort();
      init.signal?.addEventListener("abort", onAbort, { once: true });
      req.once("error", reject);
      req.once("close", () => init.signal?.removeEventListener("abort", onAbort));
      req.end();
    });
  };
}
