import type { FepChange, FepClient, HumanityRecord } from "./client.js";

/** A local projection must make upserts and removals idempotent by stable key. */
export interface SyncTarget {
  upsert(key: string, record: HumanityRecord, change: FepChange): Promise<boolean | void> | boolean | void;
  remove(key: string, reason: "withdrawn" | "removed", change: FepChange): Promise<boolean | void> | boolean | void;
}

export interface AppliedSyncEvent {
  change: FepChange;
  appliedAs: "upsert" | "withdrawn" | "removed";
  result: "applied" | "ignored_stale";
}

export interface SyncResult {
  checkpoint: string;
  eventsProcessed: number;
  pagesProcessed: number;
  hasMore: boolean;
}

/**
 * Apply a bounded number of change-feed pages to a local projection.
 * The returned checkpoint is safe to persist only after this function resolves.
 * If processing fails, callers should retain their previous checkpoint; replay is
 * expected and the target must therefore be idempotent.
 */
export async function synchronizeChanges(
  client: Pick<FepClient, "listChanges" | "getRecord">,
  target: SyncTarget,
  checkpoint: string,
  options: { limit?: number; maxPages?: number; onEventApplied?: (event: AppliedSyncEvent) => Promise<void> | void } = {},
): Promise<SyncResult> {
  const limit = options.limit ?? 50;
  const maxPages = options.maxPages ?? 10;
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new RangeError("limit must be between 1 and 100");
  if (!Number.isInteger(maxPages) || maxPages < 1 || maxPages > 100) throw new RangeError("maxPages must be between 1 and 100");
  let cursor = checkpoint || undefined;
  let latestCheckpoint = checkpoint;
  let eventsProcessed = 0;
  let pagesProcessed = 0;
  let hasMore = false;

  while (pagesProcessed < maxPages) {
    const page = await client.listChanges({ limit, ...(cursor ? { cursor } : {}) });
    let previousSequence = 0;
    for (const change of page.items) {
      if (change.sequence <= previousSequence) throw new Error("Change feed sequence is not strictly increasing within the page");
      previousSequence = change.sequence;
      let appliedAs: AppliedSyncEvent["appliedAs"];
      let operationResult: boolean | void;
      if (change.operation === "upsert") {
        const result = await client.getRecord(change.key);
        if (!result.record) throw new Error(`Record ${change.key} was not returned for an upsert event`);
        // The record may have changed again after this event was emitted.
        if (result.record.status === "withdrawn") {
          operationResult = await target.remove(change.key, "withdrawn", change);
          appliedAs = "withdrawn";
        } else if (result.record.visibility !== "public") {
          operationResult = await target.remove(change.key, "removed", change);
          appliedAs = "removed";
        } else {
          operationResult = await target.upsert(change.key, result.record, change);
          appliedAs = "upsert";
        }
      } else {
        operationResult = await target.remove(change.key, change.operation, change);
        appliedAs = change.operation;
      }
      await options.onEventApplied?.({ change, appliedAs, result: operationResult === false ? "ignored_stale" : "applied" });
      eventsProcessed += 1;
    }
    pagesProcessed += 1;
    latestCheckpoint = page.checkpoint;
    if (!page.next_cursor) { hasMore = false; break; }
    cursor = page.next_cursor;
    hasMore = true;
  }
  return { checkpoint: latestCheckpoint, eventsProcessed, pagesProcessed, hasMore };
}
