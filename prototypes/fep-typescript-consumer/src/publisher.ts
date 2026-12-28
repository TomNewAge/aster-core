/**
 * Optional publisher API client for the Python reference implementation.
 *
 * This is an implementation extension, not a write capability in FEP 0.1.
 * Keep the bearer token in operator-side secret storage; never expose it to
 * browser clients or include it in URLs.
 */
import { FepError } from "./client.js";

export interface PublisherResult {
  key: string;
  record: Record<string, unknown>;
}

export interface WithdrawalResult {
  key: string;
  status: "withdrawn";
  revision: number;
}

const KEY_PATTERN = /^[A-Za-z0-9._~-]{1,120}$/;

export class FepPublisherClient {
  private readonly origin: URL;

  constructor(
    origin: string,
    private readonly token: string,
    private readonly allowLoopbackHttp = false,
  ) {
    this.origin = new URL(origin);
    const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(this.origin.hostname);
    if (this.origin.username || this.origin.password ||
        !(this.origin.protocol === "https:" || (allowLoopbackHttp && loopback && this.origin.protocol === "http:"))) {
      throw new FepError("Publisher origin must use HTTPS (loopback HTTP is test-only)");
    }
    if (token.length < 32) throw new FepError("Publisher bearer token must contain at least 32 characters");
    this.origin.pathname = "/";
    this.origin.search = "";
    this.origin.hash = "";
  }

  private async send<T>(
    path: string,
    method: "POST" | "PUT" | "DELETE",
    body?: Record<string, unknown>,
    revision?: number,
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      Authorization: `Bearer ${this.token}`,
    };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (revision !== undefined) {
      if (!Number.isInteger(revision) || revision < 1) throw new FepError("Revision must be a positive integer");
      headers["If-Match"] = `"${revision}"`;
    }
    let response: Response;
    try {
      response = await fetch(new URL(path, this.origin), {
        method, headers, body: body === undefined ? undefined : JSON.stringify(body),
        redirect: "error", signal: AbortSignal.timeout(5000),
      });
    } catch {
      throw new FepError("Publisher request failed or attempted an unsafe redirect");
    }
    const raw = await response.text();
    let payload: any;
    try { payload = raw ? JSON.parse(raw) : {}; }
    catch { throw new FepError("Publisher endpoint returned invalid JSON", response.status); }
    if (!response.ok) {
      const message = payload?.error?.message;
      throw new FepError(typeof message === "string" ? message : "Publisher request failed", response.status);
    }
    return payload as T;
  }

  async create(record: Record<string, unknown>): Promise<PublisherResult> {
    return this.send<PublisherResult>("/publisher/v1/records", "POST", record);
  }

  async update(key: string, record: Record<string, unknown>, currentRevision: number): Promise<PublisherResult> {
    if (!KEY_PATTERN.test(key)) throw new FepError("Invalid publisher record key");
    return this.send<PublisherResult>(`/publisher/v1/records/${key}`, "PUT", record, currentRevision);
  }

  async withdraw(key: string, currentRevision: number): Promise<WithdrawalResult> {
    if (!KEY_PATTERN.test(key)) throw new FepError("Invalid publisher record key");
    return this.send<WithdrawalResult>(`/publisher/v1/records/${key}`, "DELETE", undefined, currentRevision);
  }
}
