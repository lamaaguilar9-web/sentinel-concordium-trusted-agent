/**
 * Verified-by-Concordium x402 Testnet Payment Gate.
 *
 * Enforces Concordium ZKP-backed accountability BEFORE any x402 Testnet payment authorization
 * (`PAYMENT-SIGNATURE` v2 on Base Sepolia Testnet `eip155:84532`) is signed or transmitted.
 */

import { randomBytes } from "node:crypto";
import {
  AccountabilityTrail,
  type ChainedAccountabilityRecord,
  type GateDecision,
} from "./auditTrail.js";
import type {
  BadgeVerificationReport,
  ConcordiumVerifierAdapter,
} from "./concordiumVerifier.js";
import { CONCORDIUM_TESTNET, SENTINEL_IDENTITY } from "./constants.js";

export interface X402AcceptEntry {
  scheme: string;
  network: string;
  asset: string;
  amount: string;
  payTo: string;
  maxTimeoutSeconds: number;
}

export interface X402ChallengePayload {
  x402Version: number;
  resource?: { url?: string; mimeType?: string };
  accepts: X402AcceptEntry[];
}

export interface TrustedX402CallInput {
  targetUrl: string;
  requestBody: Record<string, unknown>;
  counterpartyBadgeTokenAddress: string;
  expectedCis8EvmAddress?: string;
  requireCis8WalletMatch?: boolean;
  finalizedBlockHashHex?: string | null;
  payerTestnetSigner: (params: {
    accept: X402AcceptEntry;
    nonceHex: string;
    concordiumOwnerDid: string;
    badgeTokenAddress: string;
  }) => Promise<string>;
}

export interface TrustedX402CallOutcome {
  authorized: boolean;
  decision: GateDecision;
  reason: string;
  badgeReport: BadgeVerificationReport;
  httpStatus: number | null;
  responseBody: Record<string, unknown> | null;
  settlementHeaderB64: string | null;
  auditRecord: ChainedAccountabilityRecord;
}

function decodePaymentRequiredHeader(headerVal: string): X402ChallengePayload {
  const jsonStr = Buffer.from(headerVal, "base64").toString("utf8");
  return JSON.parse(jsonStr) as X402ChallengePayload;
}

export class TrustedX402Gate {
  private readonly verifier: ConcordiumVerifierAdapter;
  private readonly auditTrail: AccountabilityTrail;
  private readonly fetchImpl: typeof fetch;

  constructor(params: {
    verifier: ConcordiumVerifierAdapter;
    auditTrail: AccountabilityTrail;
    fetchImpl?: typeof fetch;
  }) {
    this.verifier = params.verifier;
    this.auditTrail = params.auditTrail;
    this.fetchImpl = params.fetchImpl ?? fetch;
  }

  public async executeVerifiedTestnetCall(
    input: TrustedX402CallInput
  ): Promise<TrustedX402CallOutcome> {
    // Step 1: Discover 402 Payment Required challenge on Testnet resource
    const probeResp = await this.fetchImpl(input.targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input.requestBody),
    });

    if (probeResp.status !== 402) {
      throw new Error(
        `Expected HTTP 402 challenge from ${input.targetUrl}, received HTTP ${probeResp.status}.`
      );
    }

    const prHeader = probeResp.headers.get("payment-required");
    const challenge: X402ChallengePayload = prHeader
      ? decodePaymentRequiredHeader(prHeader)
      : ((await probeResp.json()) as X402ChallengePayload);

    const accept = challenge.accepts[0];
    if (!accept) {
      throw new Error("Upstream 402 challenge missing accepts[0] entry.");
    }

    // Hard safety guard: Testnet-only network assertion (`eip155:84532` Base Sepolia Testnet)
    if (accept.network !== SENTINEL_IDENTITY.baseTestnetCaip2) {
      throw new Error(
        `Testnet safety boundary: expected x402 network '${SENTINEL_IDENTITY.baseTestnetCaip2}', got '${accept.network}'.`
      );
    }

    // Step 2: Verify `Verified by Concordium` CIS-8004 badge BEFORE signing any payment
    const badgeReport = await this.verifier.verifyConcordiumBadge(
      input.counterpartyBadgeTokenAddress
    );

    const ownerAccount = badgeReport.ownerAccount ?? "unknown";
    const ownerDid =
      ownerAccount !== "unknown" ? `did:ccd:testnet:acc:${ownerAccount}` : "did:ccd:testnet:unknown";

    const resolvedCis8Identifier =
      badgeReport.externalReference.identifier ?? input.expectedCis8EvmAddress ?? null;
    const walletMatchesPayTo =
      resolvedCis8Identifier !== null &&
      resolvedCis8Identifier.toLowerCase() === accept.payTo.toLowerCase();

    let blockDecision: { decision: GateDecision; reason: string } | null = null;

    const isFullyVerifiedOnChain =
      badgeReport.badgeValid ||
      (!badgeReport.hasOnChainAgentUri &&
        badgeReport.onChainCis8Verified &&
        walletMatchesPayTo);

    if (!badgeReport.statusActive) {
      blockDecision = {
        decision: "BLOCKED_INACTIVE_OR_REVOKED",
        reason: `Agent badge ${input.counterpartyBadgeTokenAddress} is missing or not Active on Concordium Testnet <12802, 0>.`,
      };
    } else if (badgeReport.hasOnChainAgentUri && !badgeReport.hashMatchesOnChain) {
      blockDecision = {
        decision: "BLOCKED_HASH_MISMATCH",
        reason: `Off-chain Agent Card SHA-256 (${badgeReport.cardSha256Hex ?? "null"}) does not match on-chain CIS-8004 metadata_hash (${badgeReport.onChainMetadataHashHex ?? "null"}).`,
      };
    } else if (!isFullyVerifiedOnChain) {
      const firstIssue = badgeReport.issues[0]?.message ?? "Concordium badge validation failed.";
      blockDecision = {
        decision: "BLOCKED_UNVERIFIED_BADGE",
        reason: `Badge '${input.counterpartyBadgeTokenAddress}' failed Verified by Concordium check: ${firstIssue}`,
      };
    } else if (input.requireCis8WalletMatch && !walletMatchesPayTo) {
      blockDecision = {
        decision: "BLOCKED_CIS8_WALLET_MISMATCH",
        reason: `x402 payTo (${accept.payTo}) does not match CIS-8 bound external wallet (${resolvedCis8Identifier ?? "none"}).`,
      };
    }

    if (blockDecision !== null) {
      const blockedAudit = this.auditTrail.append({
        timestampIso: new Date().toISOString(),
        decision: blockDecision.decision,
        reason: blockDecision.reason,
        network: "testnet",
        concordium: {
          ownerAccount,
          ownerDid,
          badgeTokenAddress: badgeReport.tokenAddress ?? input.counterpartyBadgeTokenAddress,
          tokenId: badgeReport.tokenId,
          cis8004Contract: `${CONCORDIUM_TESTNET.caip2ChainId}:12802.0`,
          cis8Contract: `${CONCORDIUM_TESTNET.caip2ChainId}:12801.0`,
          onChainMetadataHashHex: badgeReport.onChainMetadataHashHex,
          computedCardHashHex: badgeReport.cardSha256Hex,
          badgeValid: badgeReport.badgeValid,
          finalizedBlockHashHex: input.finalizedBlockHashHex ?? null,
        },
        cis8ExternalLink: {
          namespace: badgeReport.externalReference.namespace,
          identifier: resolvedCis8Identifier,
          verifiedMatchWithPayTo: walletMatchesPayTo,
        },
        x402Payment: {
          targetUrl: input.targetUrl,
          paymentNetwork: accept.network,
          asset: accept.asset,
          amountAtomic: accept.amount,
          payTo: accept.payTo,
          paymentAuthorized: false,
          paymentNonceHex: null,
          settlementTxOrId: null,
        },
      });

      return {
        authorized: false,
        decision: blockDecision.decision,
        reason: blockDecision.reason,
        badgeReport,
        httpStatus: null,
        responseBody: null,
        settlementHeaderB64: null,
        auditRecord: blockedAudit,
      };
    }

    // Step 3: Badge is Verified by Concordium! Authorize & sign Testnet x402 PAYMENT-SIGNATURE
    const nonceHex = `0x${randomBytes(32).toString("hex")}`;
    const paymentSignatureB64 = await input.payerTestnetSigner({
      accept,
      nonceHex,
      concordiumOwnerDid: ownerDid,
      badgeTokenAddress: badgeReport.tokenAddress ?? input.counterpartyBadgeTokenAddress,
    });

    const paidResp = await this.fetchImpl(input.targetUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": paymentSignatureB64,
      },
      body: JSON.stringify(input.requestBody),
    });

    const settlementHeaderB64 = paidResp.headers.get("payment-response");
    let settlementTxOrId: string | null = null;
    if (settlementHeaderB64) {
      try {
        const decoded = JSON.parse(
          Buffer.from(settlementHeaderB64, "base64").toString("utf8")
        ) as { transaction?: string };
        settlementTxOrId = decoded.transaction ?? null;
      } catch {
        settlementTxOrId = null;
      }
    }

    const responseBody = (await paidResp.json()) as Record<string, unknown>;

    const authorizedAudit = this.auditTrail.append({
      timestampIso: new Date().toISOString(),
      decision: "AUTHORIZED_X402_TESTNET",
      reason:
        "Verified by Concordium badge active, SHA-256 card hash anchored on <12802, 0>, and x402 Testnet payment authorized.",
      network: "testnet",
      concordium: {
        ownerAccount,
        ownerDid,
        badgeTokenAddress: badgeReport.tokenAddress ?? input.counterpartyBadgeTokenAddress,
        tokenId: badgeReport.tokenId,
        cis8004Contract: `${CONCORDIUM_TESTNET.caip2ChainId}:12802.0`,
        cis8Contract: `${CONCORDIUM_TESTNET.caip2ChainId}:12801.0`,
        onChainMetadataHashHex: badgeReport.onChainMetadataHashHex,
        computedCardHashHex: badgeReport.cardSha256Hex,
        badgeValid: true,
        finalizedBlockHashHex: input.finalizedBlockHashHex ?? null,
      },
      cis8ExternalLink: {
        namespace: badgeReport.externalReference.namespace ?? SENTINEL_IDENTITY.baseTestnetCaip2,
        identifier: resolvedCis8Identifier,
        verifiedMatchWithPayTo: walletMatchesPayTo,
      },
      x402Payment: {
        targetUrl: input.targetUrl,
        paymentNetwork: accept.network,
        asset: accept.asset,
        amountAtomic: accept.amount,
        payTo: accept.payTo,
        paymentAuthorized: true,
        paymentNonceHex: nonceHex,
        settlementTxOrId,
      },
    });

    return {
      authorized: true,
      decision: "AUTHORIZED_X402_TESTNET",
      reason: authorizedAudit.reason,
      badgeReport,
      httpStatus: paidResp.status,
      responseBody,
      settlementHeaderB64,
      auditRecord: authorizedAudit,
    };
  }
}
