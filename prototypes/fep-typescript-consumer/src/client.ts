/**
 * Independent, read-only FEP 0.1 consumer.
 *
 * This module intentionally uses only Node's built-in fetch and URL APIs.
 * It never follows record links or links embedded inside records.
 */
export type RecordType = "initiative" | "need" | "offer" | "resource";

export interface DiscoveryDocument {
  protocol: "aster-fep";
  protocol_version: string;
  participant: { id: string; name: string };
  origin: string;
  records_endpoint: string;
  supported_record_types: RecordType[];
  supported_visibility: string[];
  extensions?: { change_feed?: { version: string; endpoint: string; cursor_pagination: boolean; scope: string } };
  capabilities: {
    list_records: boolean;
    retrieve_record: boolean;
    conditional_requests: boolean;
    cursor_pagination: boolean;
    restricted_records: boolean;
    write_api: boolean;
    [key: string]: unknown;
  };
  updated_at: string;
}

export interface RecordIndexItem {
  key: string;
  record_url: string;
  id: string;
  type: RecordType;
  updated_at: string;
}

export interface RecordList {
  protocol: "aster-fep";
  protocol_version: string;
  items: RecordIndexItem[];
  next_cursor: string | null;
}

export interface FepChange {
  sequence: number;
  key: string;
  id: string;
  type: RecordType;
  operation: "upsert" | "withdrawn" | "removed";
  revision: number;
  updated_at: string;
}

export interface FepChangeList {
  protocol: "aster-fep";
  protocol_version: string;
  items: FepChange[];
  next_cursor: string | null;
  checkpoint: string;
}
export interface HumanityRecord {
  schema_version: string;
  id: string;
  type: RecordType;
  publisher: { id: string; name: string };
  title: string;
  summary: string;
  status: string;
  visibility: "public" | "unlisted" | "restricted";
  revision?: number;
  updated_at: string;
  [key: string]: unknown;
}

export class FepError extends Error {
  constructor(
    message: string,
    public readonly status?: number,
  ) {
    super(message);
    this.name = "FepError";
  }
}

const RECORD_TYPES = new Set<RecordType>(["initiative", "need", "offer", "resource"]);
const KEY_PATTERN = /^[A-Za-z0-9._~-]{1,120}$/;
const MAX_RESPONSE_BYTES = 1024 * 1024;

async function readResponseText(response: Response): Promise<string> {
  const declaredLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    if (response.body) await response.body.cancel().catch(() => undefined);
    throw new FepError("FEP endpoint response exceeds the 1 MiB limit", response.status);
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
        throw new FepError("FEP endpoint response exceeds the 1 MiB limit", response.status);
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

function parseJson<T>(body: string, status: number): T {
  try {
    return JSON.parse(body) as T;
  } catch {
    throw new FepError("FEP endpoint returned invalid JSON", status);
  }
}

function sameOriginUrl(value: string, expectedOrigin: URL, allowLoopbackHttp: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new FepError("FEP endpoint URL is invalid");
  }
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(parsed.hostname);
  const schemeAllowed = parsed.protocol === "https:" || (allowLoopbackHttp && loopback && parsed.protocol === "http:");
  if (!schemeAllowed || parsed.origin !== expectedOrigin.origin || parsed.username || parsed.password) {
    throw new FepError("FEP endpoint must use the configured participant origin and an allowed scheme");
  }
  return parsed;
}

async function request(url: URL, headers: HeadersInit = {}): Promise<Response> {
  try {
    return await fetch(url, { headers, redirect: "error", signal: AbortSignal.timeout(5000) });
  } catch {
    throw new FepError("FEP request failed or attempted an unsafe redirect");
  }
}

export class FepClient {
  private readonly origin: URL;
  private discovery?: DiscoveryDocument;

  constructor(origin: string, private readonly allowLoopbackHttp = false) {
    this.origin = new URL(origin);
    const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(this.origin.hostname);
    if (this.origin.username || this.origin.password ||
        !(this.origin.protocol === "https:" || (allowLoopbackHttp && loopback && this.origin.protocol === "http:"))) {
      throw new FepError("Participant origin must be HTTPS (loopback HTTP is test-only)");
    }
    this.origin.pathname = "/";
    this.origin.search = "";
    this.origin.hash = "";
  }

  async discover(): Promise<DiscoveryDocument> {
    const url = new URL("/.well-known/humanity-federation", this.origin);
    const response = await request(url, { Accept: "application/json" });
    if (!response.ok) throw new FepError("Discovery request failed", response.status);
    const doc = parseJson<DiscoveryDocument>(await readResponseText(response), response.status);
    if (doc.protocol !== "aster-fep" || doc.protocol_version !== "0.1") {
      throw new FepError("Unsupported FEP protocol or version");
    }
    if (!doc.capabilities?.list_records || !doc.capabilities?.retrieve_record) {
      throw new FepError("Participant does not advertise the required read capabilities");
    }
    const advertisedOrigin = sameOriginUrl(doc.origin, this.origin, this.allowLoopbackHttp);
    const recordsEndpoint = sameOriginUrl(doc.records_endpoint, this.origin, this.allowLoopbackHttp);
    if (advertisedOrigin.pathname !== "/" || recordsEndpoint.pathname !== "/federation/v1/records") {
      throw new FepError("Discovery origin or records endpoint does not match the FEP contract");
    }
    if (!Array.isArray(doc.supported_record_types) ||
        doc.supported_record_types.some((type) => !RECORD_TYPES.has(type))) {
      throw new FepError("Discovery contains unsupported record types");
    }
    this.discovery = doc;
    return doc;
  }

  private recordsEndpoint(): URL {
    if (!this.discovery) throw new FepError("Call discover() before using the read API");
    return sameOriginUrl(this.discovery.records_endpoint, this.origin, this.allowLoopbackHttp);
  }

  async listRecords(options: {
    type?: RecordType;
    updatedSince?: string;
    limit?: number;
    cursor?: string;
  } = {}): Promise<RecordList> {
    const url = this.recordsEndpoint();
    if (options.type) url.searchParams.set("type", options.type);
    if (options.updatedSince) url.searchParams.set("updated_since", options.updatedSince);
    if (options.limit !== undefined) url.searchParams.set("limit", String(options.limit));
    if (options.cursor !== undefined) url.searchParams.set("cursor", options.cursor);
    const response = await request(url, { Accept: "application/json" });
    if (!response.ok) throw new FepError("FEP list request failed", response.status);
    const result = parseJson<RecordList>(await readResponseText(response), response.status);
    if (result.protocol !== "aster-fep" || result.protocol_version !== "0.1" ||
        !Array.isArray(result.items) ||
        !(result.next_cursor === null || typeof result.next_cursor === "string")) {
      throw new FepError("FEP list response does not match the 0.1 contract");
    }
    for (const item of result.items) {
      if (!KEY_PATTERN.test(item.key) || !RECORD_TYPES.has(item.type)) {
        throw new FepError("FEP list contains an invalid record reference");
      }
      const recordUrl = sameOriginUrl(item.record_url, this.origin, this.allowLoopbackHttp);
      if (recordUrl.pathname !== `/federation/v1/records/${item.key}`) {
        throw new FepError("Record URL does not match its origin-local key");
      }
    }
    return result;
  }

  async listChanges(options: { limit?: number; cursor?: string } = {}): Promise<FepChangeList> {
    if (!this.discovery) throw new FepError("Call discover() before using the read API");
    const extension = this.discovery.extensions?.change_feed;
    if (!extension || extension.version !== "0.1-alpha" || !extension.cursor_pagination) {
      throw new FepError("Participant does not advertise the experimental change-feed extension");
    }
    const url = sameOriginUrl(extension.endpoint, this.origin, this.allowLoopbackHttp);
    if (url.pathname !== "/federation/v1/changes") throw new FepError("Change-feed endpoint does not match the advertised contract");
    if (options.limit !== undefined) url.searchParams.set("limit", String(options.limit));
    if (options.cursor !== undefined) url.searchParams.set("cursor", options.cursor);
    const response = await request(url, { Accept: "application/json" });
    if (!response.ok) throw new FepError("FEP change-feed request failed", response.status);
    const result = parseJson<FepChangeList>(await readResponseText(response), response.status);
    if (result.protocol !== "aster-fep" || result.protocol_version !== "0.1" ||
        !Array.isArray(result.items) || typeof result.checkpoint !== "string" ||
        !(result.next_cursor === null || typeof result.next_cursor === "string")) {
      throw new FepError("FEP change-feed response does not match the advertised extension");
    }
    for (const item of result.items) {
      if (!Number.isSafeInteger(item.sequence) || item.sequence < 1 || !KEY_PATTERN.test(item.key) ||
          !RECORD_TYPES.has(item.type) || !["upsert", "withdrawn", "removed"].includes(item.operation) ||
          !Number.isSafeInteger(item.revision) || item.revision < 1 || typeof item.updated_at !== "string") {
        throw new FepError("FEP change feed contains an invalid event");
      }
    }
    return result;
  }
  async getRecord(key: string, etag?: string): Promise<{ record: HumanityRecord | null; etag?: string; notModified: boolean }> {
    if (!KEY_PATTERN.test(key)) throw new FepError("Invalid FEP record key");
    const url = new URL(`/federation/v1/records/${key}`, this.origin);
    const headers: Record<string, string> = { Accept: "application/json" };
    if (etag) headers["If-None-Match"] = etag;
    const response = await request(url, headers);
    if (response.status === 304) {
      return { record: null, etag: response.headers.get("etag") ?? etag, notModified: true };
    }
    if (!response.ok) throw new FepError("FEP record retrieval failed", response.status);
    const record = parseJson<HumanityRecord>(await readResponseText(response), response.status);
    if (record.schema_version !== "0.1" || !RECORD_TYPES.has(record.type) ||
        typeof record.id !== "string" || typeof record.publisher?.id !== "string") {
      throw new FepError("Retrieved record does not satisfy the common FEP record envelope");
    }
    if (record.visibility === "restricted") throw new FepError("Restricted records are outside unauthenticated FEP 0.1");
    return { record, etag: response.headers.get("etag") ?? undefined, notModified: false };
  }
}
