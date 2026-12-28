/**
 * Black-box FEP 0.1 read-profile conformance probe.
 *
 * The harness performs only documented read requests. It does not attempt
 * publisher-extension calls, authenticate, follow embedded links, or claim
 * full schema/identity/trust validation.
 */
export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skip";
  detail: string;
}

export interface ConformanceReport {
  harness: "aster-fep-conformance";
  harness_version: "0.1.0-alpha.2";
  target: string;
  protocol_version?: string;
  started_at: string;
  completed_at: string;
  summary: { passed: number; failed: number; skipped: number };
  checks: CheckResult[];
}

export interface HarnessOptions {
  allowLoopbackHttp?: boolean;
  timeoutMs?: number;
}

const TYPES = ["initiative", "need", "offer", "resource"] as const;
const KEY_PATTERN = /^[A-Za-z0-9._~-]{1,120}$/;
const MAX_RESPONSE_BYTES = 1024 * 1024;

async function readResponseText(response: Response): Promise<string> {
  const declaredLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    if (response.body) await response.body.cancel().catch(() => undefined);
    throw new Error("Response exceeds the 1 MiB conformance limit");
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => undefined);
        throw new Error("Response exceeds the 1 MiB conformance limit");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder("utf-8").decode(bytes);
}

function loopback(host: string): boolean {
  return ["127.0.0.1", "localhost", "[::1]"].includes(host);
}

export async function runConformance(
  target: string,
  options: HarnessOptions = {},
): Promise<ConformanceReport> {
  const started = new Date().toISOString();
  const checks: CheckResult[] = [];
  let origin: URL;
  try {
    origin = new URL(target);
    if (origin.username || origin.password || origin.search || origin.hash ||
        !(origin.protocol === "https:" ||
          (options.allowLoopbackHttp === true && origin.protocol === "http:" && loopback(origin.hostname)))) {
      throw new Error("Target must be HTTPS; loopback HTTP requires explicit test mode");
    }
    origin.pathname = "/";
  } catch (error) {
    throw new Error(error instanceof Error ? error.message : "Invalid target URL");
  }

  const timeoutMs = options.timeoutMs ?? 5000;
  const request = async (path: string, headers: HeadersInit = {}): Promise<Response> => {
    const url = new URL(path, origin);
    if (url.origin !== origin.origin) throw new Error("Harness attempted a cross-origin request");
    return fetch(url, { headers, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
  };
  const check = (id: string, condition: boolean, detail: string) => {
    checks.push({ id, status: condition ? "pass" : "fail", detail });
  };
  const skip = (id: string, detail: string) => checks.push({ id, status: "skip", detail });
  const json = async (response: Response): Promise<any> => {
    try { return JSON.parse(await readResponseText(response)); }
    catch (error) {
      if (error instanceof Error && error.message.includes("1 MiB conformance limit")) throw error;
      throw new Error(`Expected JSON response, received invalid JSON (HTTP ${response.status})`);
    }
  };

  let protocolVersion: string | undefined;
  try {
    const response = await request("/.well-known/humanity-federation", { Accept: "application/json" });
    check("discovery.http_200", response.status === 200, `HTTP ${response.status}`);
    if (response.status !== 200) throw new Error("Discovery endpoint did not return HTTP 200");
    const discovery = await json(response);
    protocolVersion = typeof discovery.protocol_version === "string" ? discovery.protocol_version : undefined;
    check("discovery.protocol", discovery.protocol === "aster-fep", `protocol=${String(discovery.protocol)}`);
    check("discovery.version", discovery.protocol_version === "0.1", `protocol_version=${String(discovery.protocol_version)}`);
    check("discovery.participant", typeof discovery.participant?.id === "string" &&
      typeof discovery.participant?.name === "string", "Participant id and name are present");
    check("discovery.origin", typeof discovery.origin === "string" && new URL(discovery.origin).origin === origin.origin,
      "Advertised origin matches target origin");
    const endpoint = typeof discovery.records_endpoint === "string" ? new URL(discovery.records_endpoint) : null;
    check("discovery.records_endpoint", !!endpoint && endpoint.origin === origin.origin &&
      endpoint.pathname === "/federation/v1/records", "Records endpoint is origin-local and uses the FEP path");
    check("discovery.record_types", Array.isArray(discovery.supported_record_types) &&
      TYPES.every((type) => discovery.supported_record_types.includes(type)),
      "All four FEP record types are advertised");
    check("discovery.read_capabilities", discovery.capabilities?.list_records === true &&
      discovery.capabilities?.retrieve_record === true, "List and retrieve capabilities are true");
    check("discovery.write_boundary", discovery.capabilities?.write_api === false,
      "FEP 0.1 write_api is false (publisher extension is separate)");

    const listResponse = await request("/federation/v1/records?limit=25", { Accept: "application/json" });
    check("records.list_http_200", listResponse.status === 200, `HTTP ${listResponse.status}`);
    if (listResponse.status !== 200) throw new Error("Records collection did not return HTTP 200");
    const listing = await json(listResponse);
    check("records.list_envelope", listing.protocol === "aster-fep" &&
      listing.protocol_version === "0.1" && Array.isArray(listing.items) &&
      (listing.next_cursor === null || typeof listing.next_cursor === "string"),
      "Collection envelope and cursor have expected types");

    let firstKey: string | undefined;
    let validItems = true;
    if (Array.isArray(listing.items)) {
      for (const item of listing.items) {
        const keyOk = typeof item?.key === "string" && KEY_PATTERN.test(item.key);
        const typeOk = TYPES.includes(item?.type);
        let urlOk = false;
        try {
          const recordUrl = new URL(item.record_url);
          urlOk = recordUrl.origin === origin.origin && recordUrl.pathname === `/federation/v1/records/${item.key}`;
        } catch { /* malformed URL */ }
        if (keyOk && typeOk && urlOk && !firstKey) firstKey = item.key;
        validItems = validItems && keyOk && typeOk && urlOk &&
          typeof item.id === "string" && typeof item.updated_at === "string";
      }
    }
    check("records.list_items", validItems, "Every returned item has a valid key, type, id, timestamp and origin-local record URL");

    if (firstKey) {
      const recordResponse = await request(`/federation/v1/records/${firstKey}`, { Accept: "application/json" });
      check("records.retrieve_http_200", recordResponse.status === 200, `HTTP ${recordResponse.status}`);
      if (recordResponse.status === 200) {
        const record = await json(recordResponse);
        check("records.common_envelope", record.schema_version === "0.1" &&
          TYPES.includes(record.type) && typeof record.id === "string" &&
          typeof record.publisher?.id === "string" && typeof record.title === "string" &&
          typeof record.summary === "string" && ["public", "unlisted"].includes(record.visibility),
          "Retrieved record contains the common public FEP 0.1 envelope");
        const etag = recordResponse.headers.get("etag");
        const modified = recordResponse.headers.get("last-modified");
        check("cache.validators_present", !!etag && !!modified,
          "Record response includes ETag and Last-Modified");
        if (etag) {
          const conditional = await request(`/federation/v1/records/${firstKey}`, {
            Accept: "application/json", "If-None-Match": etag,
          });
          check("cache.etag_304", conditional.status === 304,
            `If-None-Match returned HTTP ${conditional.status}`);
        } else skip("cache.etag_304", "Skipped because no ETag was supplied");
        if (modified) {
          const conditional = await request(`/federation/v1/records/${firstKey}`, {
            Accept: "application/json", "If-Modified-Since": modified,
          });
          check("cache.last_modified_304", conditional.status === 304,
            `If-Modified-Since returned HTTP ${conditional.status}`);
        } else skip("cache.last_modified_304", "Skipped because no Last-Modified was supplied");
      } else {
        skip("records.common_envelope", "Skipped because retrieval failed");
        skip("cache.validators_present", "Skipped because retrieval failed");
        skip("cache.etag_304", "Skipped because retrieval failed");
        skip("cache.last_modified_304", "Skipped because retrieval failed");
      }
    } else {
      skip("records.retrieve_http_200", "Participant has no listed public record to retrieve");
      skip("records.common_envelope", "No public record available");
      skip("cache.validators_present", "No public record available");
      skip("cache.etag_304", "No public record available");
      skip("cache.last_modified_304", "No public record available");
    }

    // Exercise pagination independently of the initial page size.
    const pageOneResponse = await request("/federation/v1/records?limit=1", { Accept: "application/json" });
    if (pageOneResponse.status === 200) {
      const pageOne = await json(pageOneResponse);
      if (Array.isArray(pageOne.items) && pageOne.items.length <= 1 &&
          (pageOne.next_cursor === null || typeof pageOne.next_cursor === "string")) {
        if (pageOne.next_cursor === null) {
          skip("pagination.cursor_walk", "Collection has no second page at limit=1");
          skip("pagination.no_duplicate_keys", "No cursor walk was available");
        } else {
          const seen = new Set<string>();
          for (const item of pageOne.items) if (typeof item?.key === "string") seen.add(item.key);
          let cursor: string | null = pageOne.next_cursor;
          let pages = 1;
          let walkValid = true;
          while (cursor && pages < 10) {
            const url = new URL("/federation/v1/records", origin);
            url.searchParams.set("limit", "1");
            url.searchParams.set("cursor", cursor);
            const pageResponse = await request(url.pathname + url.search, { Accept: "application/json" });
            if (pageResponse.status !== 200) { walkValid = false; break; }
            const page = await json(pageResponse);
            if (!Array.isArray(page.items) || page.items.length > 1 ||
                !(page.next_cursor === null || typeof page.next_cursor === "string")) {
              walkValid = false;
              break;
            }
            for (const item of page.items) {
              if (typeof item?.key !== "string" || seen.has(item.key)) walkValid = false;
              if (typeof item?.key === "string") seen.add(item.key);
            }
            cursor = page.next_cursor;
            pages++;
          }
          if (cursor !== null) walkValid = false;
          check("pagination.cursor_walk", walkValid && pages > 1,
            `Walked ${pages} page(s); terminal cursor=${cursor === null}`);
          check("pagination.no_duplicate_keys", walkValid,
            `Observed ${seen.size} unique record key(s) across pages`);
        }
      } else {
        check("pagination.cursor_walk", false, "Limit=1 response has an invalid page envelope");
        check("pagination.no_duplicate_keys", false, "Cannot verify duplicate keys with invalid page envelope");
      }
    } else {
      check("pagination.cursor_walk", false, `Limit=1 returned HTTP ${pageOneResponse.status}`);
      check("pagination.no_duplicate_keys", false, "Cannot inspect pagination after failed request");
    }

    const malformedCursor = await request("/federation/v1/records?cursor=not-a-valid-cursor");
    check("errors.malformed_cursor_400", malformedCursor.status === 400,
      `Malformed cursor returned HTTP ${malformedCursor.status}`);
    const invalidKey = await request("/federation/v1/records/invalid!key");
    check("errors.invalid_key_400", invalidKey.status === 400,
      `Encoded path traversal key returned HTTP ${invalidKey.status}`);

    const invalidType = await request("/federation/v1/records?type=not-a-fep-type");
    check("errors.invalid_type_400", invalidType.status === 400,
      `Unsupported type query returned HTTP ${invalidType.status}`);
    const missing = await request("/federation/v1/records/conformance-missing-record");
    check("errors.missing_record_404", missing.status === 404,
      `Unknown record key returned HTTP ${missing.status}`);
  } catch (error) {
    checks.push({
      id: "harness.execution",
      status: "fail",
      detail: error instanceof Error ? error.message : "Unexpected harness failure",
    });
  }

  const summary = {
    passed: checks.filter((item) => item.status === "pass").length,
    failed: checks.filter((item) => item.status === "fail").length,
    skipped: checks.filter((item) => item.status === "skip").length,
  };
  return {
    harness: "aster-fep-conformance",
    harness_version: "0.1.0-alpha.2",
    target: origin.origin,
    protocol_version: protocolVersion,
    started_at: started,
    completed_at: new Date().toISOString(),
    summary,
    checks,
  };
}
