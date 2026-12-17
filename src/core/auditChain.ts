import crypto from "node:crypto";

export interface AuditChainEntry {
  index: number;
  timestamp: string;
  eventType: string;
  actionId?: string | undefined;
  actor: string;
  details: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  entriesChecked: number;
  headHash: string;
  brokenIndex?: number | undefined;
  reason?: string | undefined;
}

const GENESIS_HASH = "0".repeat(64);

export function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonValue);
  }
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const child = (value as Record<string, unknown>)[key];
      if (child !== undefined) {
        out[key] = sortJsonValue(child);
      }
    }
    return out;
  }
  return value;
}

export function computeEntryHash(entryWithoutHash: Omit<AuditChainEntry, "entryHash">): string {
  const canonical = JSON.stringify(sortJsonValue(entryWithoutHash));
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Verifies cryptographic continuity of an exported audit ledger array.
 */
export function verifyAuditEntries(entries: readonly AuditChainEntry[]): AuditVerificationResult {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry === undefined) {
      return {
        valid: false,
        entriesChecked: i,
        headHash: expectedPrev,
        brokenIndex: i,
        reason: "Missing entry",
      };
    }
    if (entry.index !== i) {
      return {
        valid: false,
        entriesChecked: i,
        headHash: expectedPrev,
        brokenIndex: i,
        reason: `Expected index ${i}, got ${entry.index}`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        entriesChecked: i,
        headHash: expectedPrev,
        brokenIndex: i,
        reason: "Previous hash link mismatch",
      };
    }
    const { entryHash, ...body } = entry;
    const recomputed = computeEntryHash(body);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        entriesChecked: i,
        headHash: expectedPrev,
        brokenIndex: i,
        reason: "Entry SHA-256 digest mismatch (tampered payload or metadata)",
      };
    }
    expectedPrev = entryHash;
  }

  return {
    valid: true,
    entriesChecked: entries.length,
    headHash: expectedPrev,
  };
}

/**
 * Append-only SHA-256 hash-chained audit ledger.
 */
export class AuditChain {
  private readonly entries: AuditChainEntry[] = [];

  append(
    eventType: string,
    actor: string,
    details: Record<string, unknown>,
    actionId?: string,
    now: Date = new Date(),
  ): AuditChainEntry {
    const prevHash = this.entries[this.entries.length - 1]?.entryHash ?? GENESIS_HASH;
    const index = this.entries.length;
    const body: Omit<AuditChainEntry, "entryHash"> = {
      index,
      timestamp: now.toISOString(),
      eventType,
      ...(actionId !== undefined ? { actionId } : {}),
      actor,
      details: sortJsonValue(details) as Record<string, unknown>,
      prevHash,
    };
    const entry: AuditChainEntry = {
      ...body,
      entryHash: computeEntryHash(body),
    };
    this.entries.push(entry);
    return structuredClone(entry);
  }

  getEntries(): AuditChainEntry[] {
    return this.entries.map((e) => structuredClone(e));
  }

  verifyChain(): AuditVerificationResult {
    return verifyAuditEntries(this.entries);
  }
}
