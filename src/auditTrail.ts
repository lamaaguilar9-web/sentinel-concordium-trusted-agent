/**
 * Append-only, SHA-256 hash-chained accountability trail for Concordium-verified x402 calls.
 * Ties every authorized or rejected x402 payment decision to an on-chain Concordium identity anchor.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, appendFileSync } from "node:fs";
import { dirname } from "node:path";

export type GateDecision =
  | "AUTHORIZED_X402_TESTNET"
  | "BLOCKED_UNVERIFIED_BADGE"
  | "BLOCKED_HASH_MISMATCH"
  | "BLOCKED_CIS8_WALLET_MISMATCH"
  | "BLOCKED_INACTIVE_OR_REVOKED";

export interface AccountabilityRecordInput {
  timestampIso: string;
  decision: GateDecision;
  reason: string;
  network: "testnet";
  concordium: {
    ownerAccount: string;
    ownerDid: string;
    badgeTokenAddress: string | null;
    tokenId: number | null;
    cis8004Contract: string;
    cis8Contract: string;
    onChainMetadataHashHex: string | null;
    computedCardHashHex: string | null;
    badgeValid: boolean;
    finalizedBlockHashHex: string | null;
  };
  cis8ExternalLink: {
    namespace: string | null;
    identifier: string | null;
    verifiedMatchWithPayTo: boolean;
  };
  x402Payment: {
    targetUrl: string;
    paymentNetwork: string;
    asset: string;
    amountAtomic: string;
    payTo: string;
    paymentAuthorized: boolean;
    paymentNonceHex: string | null;
    settlementTxOrId: string | null;
  };
}

export interface ChainedAccountabilityRecord extends AccountabilityRecordInput {
  sequence: number;
  prevEntryHashHex: string;
  entryHashHex: string;
}

const GENESIS_PREV_HASH = "0".repeat(64);

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj).sort();
  const pairs = sortedKeys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

export function computeEntryHash(
  sequence: number,
  prevEntryHashHex: string,
  payload: AccountabilityRecordInput
): string {
  return sha256Hex(
    canonicalJson({
      sequence,
      prevEntryHashHex,
      payload,
    })
  );
}

export class AccountabilityTrail {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  public readAll(): ChainedAccountabilityRecord[] {
    if (!existsSync(this.filePath)) {
      return [];
    }
    const raw = readFileSync(this.filePath, "utf8").trim();
    if (!raw) {
      return [];
    }
    return raw
      .split(/\r?\n/)
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line) as ChainedAccountabilityRecord);
  }

  public append(input: AccountabilityRecordInput): ChainedAccountabilityRecord {
    mkdirSync(dirname(this.filePath), { recursive: true });
    const existing = this.readAll();
    const last = existing[existing.length - 1];
    const sequence = last ? last.sequence + 1 : 1;
    const prevEntryHashHex = last ? last.entryHashHex : GENESIS_PREV_HASH;
    const entryHashHex = computeEntryHash(sequence, prevEntryHashHex, input);

    const record: ChainedAccountabilityRecord = {
      ...input,
      sequence,
      prevEntryHashHex,
      entryHashHex,
    };

    appendFileSync(this.filePath, `${JSON.stringify(record)}\n`, "utf8");
    return record;
  }

  public verifyIntegrity(): {
    valid: boolean;
    entriesChecked: number;
    headHashHex: string;
    brokenAtSequence: number | null;
  } {
    const records = this.readAll();
    let expectedPrev = GENESIS_PREV_HASH;

    for (let i = 0; i < records.length; i += 1) {
      const rec = records[i];
      if (!rec) {
        continue;
      }
      const expectedSeq = i + 1;
      if (rec.sequence !== expectedSeq || rec.prevEntryHashHex !== expectedPrev) {
        return {
          valid: false,
          entriesChecked: i,
          headHashHex: expectedPrev,
          brokenAtSequence: rec.sequence,
        };
      }
      const { sequence: _s, prevEntryHashHex: _p, entryHashHex, ...rest } = rec;
      const recomputed = computeEntryHash(rec.sequence, rec.prevEntryHashHex, rest);
      if (recomputed !== entryHashHex) {
        return {
          valid: false,
          entriesChecked: i,
          headHashHex: expectedPrev,
          brokenAtSequence: rec.sequence,
        };
      }
      expectedPrev = entryHashHex;
    }

    return {
      valid: true,
      entriesChecked: records.length,
      headHashHex: expectedPrev,
      brokenAtSequence: null,
    };
  }
}
