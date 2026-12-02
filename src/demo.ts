/**
 * End-to-End Reproducible Demo — Sentinel Fleet x Concordium Trusted Agents Hackathon (Testnet)
 *
 * Verifies Sentinel Fleet's real minted Agent #1675 (`JyP9WWZcozovMYLJWWexS`) on Concordium
 * Testnet (<12802, 0> CIS-8004 + <12801, 0> CIS-8) before gating an x402 Testnet call.
 *
 * Run live against Concordium Testnet gRPC + Agent Registry MCP:
 *   npm run demo
 * Or offline deterministic mode:
 *   npm run demo:offline
 */

import { createServer, type Server } from "node:http";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { AccountabilityTrail } from "./auditTrail.js";
import { buildSentinelAgentCard, computeCis2TokenAddress } from "./agentCard.js";
import {
  buildCis8CanonicalBytes,
  recoverUncompressedPubKeyFromPersonalSign,
  verifyCis8ProofAndBuildEnvelope,
} from "./cis8Linker.js";
import {
  type AgentRegistryMcpBuildRegisterResult,
  type BadgeVerificationReport,
  type ConcordiumTestnetChainSnapshot,
  type ConcordiumVerifierAdapter,
  deriveEvmAddressFromSecp256k1Hex,
  LiveConcordiumTestnetVerifier,
  type OnChainAgentAndCis8Report,
} from "./concordiumVerifier.js";
import {
  CONCORDIUM_TESTNET,
  PUBLIC_TESTNET_REFERENCE_BADGES,
  SENTINEL_IDENTITY,
} from "./constants.js";
import { TrustedX402Gate, type X402ChallengePayload } from "./x402TrustedGate.js";

class OfflineDeterministicTestnetVerifier implements ConcordiumVerifierAdapter {
  public async inspectTestnetChain(
    ownerAccount: string = SENTINEL_IDENTITY.concordiumTestnetAccount
  ): Promise<ConcordiumTestnetChainSnapshot> {
    return {
      network: "testnet",
      grpcEndpoint: "offline-fixture (grpc.testnet.concordium.com:20000)",
      genesisHashHex: CONCORDIUM_TESTNET.genesisHashHex,
      genesisMatchesExpected: true,
      finalizedBlockHashHex: "4b84db548fb7695abfd3d2fb7d7aee6e14e6301777b41db0af534fe05906b43c",
      finalizedBlockHeight: String(SENTINEL_IDENTITY.registrationBlockHeight),
      ownerAccount: {
        address: ownerAccount,
        existsOnChain: true,
        balanceMicroCcd: "19995000000",
        credentialCount: 1,
      },
      contracts: {
        cis8004Exists: true,
        cis8004Name: "init_CIS-8004",
        cis8Exists: true,
        cis8Name: "init_CIS-8",
      },
    };
  }

  public async inspectOnChainAgentRecord(tokenAddress: string): Promise<OnChainAgentAndCis8Report> {
    return {
      tokenAddress,
      tokenId: SENTINEL_IDENTITY.agentTokenId,
      ownerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
      agentWallet: SENTINEL_IDENTITY.concordiumTestnetAccount,
      status: "Active",
      registeredAt: "2026-12-02T23:13:56.605+00:00",
      agentUri: null,
      metadataHashHex: "8ae4861e5313d83ba09b977d96d4a59d760bbc8507ae9207b1044ccb8be291cd",
      cis8: {
        linked: true,
        contractIndex: 12801,
        namespace: "eip155:8453",
        keyType: "secp256k1-uncompressed",
        publicKeyHex: SENTINEL_IDENTITY.onChainUncompressedPubKeyHex,
        derivedEvmAddress: deriveEvmAddressFromSecp256k1Hex(
          SENTINEL_IDENTITY.onChainUncompressedPubKeyHex
        ),
        registryStatus: "Active",
        registryOwner: SENTINEL_IDENTITY.concordiumTestnetAccount,
        proofScheme: "ethereum-personal-sign",
        ownerMatchesAgent: true,
      },
    };
  }

  public async verifyConcordiumBadge(badgeTokenOrAccount: string): Promise<BadgeVerificationReport> {
    if (badgeTokenOrAccount === PUBLIC_TESTNET_REFERENCE_BADGES.invalidHashMismatchBadge) {
      return {
        badgeIdOrAccount: badgeTokenOrAccount,
        tokenAddress: badgeTokenOrAccount,
        tokenId: 1,
        ownerAccount: "3dt3UMPzRASZndjmKpSWgCP2HhmoxZrgs8FDPtZjNHZzj13hhB",
        statusActive: true,
        hasOnChainAgentUri: true,
        onChainMetadataHashHex: "aaaa".repeat(16),
        cardSha256Hex: "bbbb".repeat(16),
        hashMatchesOnChain: false,
        badgeWellFormed: false,
        badgeValid: false,
        onChainCis8Verified: false,
        externalReference: { namespace: null, identifier: null },
        issues: [
          {
            severity: "error",
            field: "metadata_hash",
            message: "card SHA-256 does not match the on-chain metadata_hash",
          },
        ],
      };
    }

    return {
      badgeIdOrAccount: badgeTokenOrAccount,
      tokenAddress: badgeTokenOrAccount,
      tokenId: SENTINEL_IDENTITY.agentTokenId,
      ownerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
      statusActive: true,
      hasOnChainAgentUri: false,
      onChainMetadataHashHex: "8ae4861e5313d83ba09b977d96d4a59d760bbc8507ae9207b1044ccb8be291cd",
      cardSha256Hex: null,
      hashMatchesOnChain: false,
      badgeWellFormed: true,
      badgeValid: false,
      onChainCis8Verified: true,
      externalReference: {
        namespace: SENTINEL_IDENTITY.baseMainnetCaip2,
        identifier: SENTINEL_IDENTITY.baseOperationalAddress,
      },
      issues: [],
    };
  }

  public async buildCis8004RegisterPayload(params: {
    sender: string;
    agentUri: string;
    metadataHashHex: string;
  }): Promise<AgentRegistryMcpBuildRegisterResult> {
    return {
      network: "testnet",
      contract_address: { index: 12802, subindex: 0 },
      receive_name: "CIS-8004.setAgentURI",
      parameter_hex: `8b0600000000000001${params.metadataHashHex}`,
      parameter_json: {
        token_id: SENTINEL_IDENTITY.agentTokenId,
        agent_uri: { Some: [params.agentUri] },
        metadata_hash: { Some: [params.metadataHashHex] },
      },
      suggested_energy: 30000,
      sender: params.sender,
    };
  }
}

async function startEphemeralTestnetX402Server(): Promise<{ server: Server; url: string }> {
  const challenge: X402ChallengePayload = {
    x402Version: 2,
    resource: {
      url: "http://127.0.0.1/testnet/api/v1/invariant_shield_scan",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: SENTINEL_IDENTITY.baseTestnetCaip2, // Base Sepolia Testnet ONLY
        asset: SENTINEL_IDENTITY.baseSepoliaUsdcAsset,
        amount: "50000", // 0.05 Testnet USDC
        payTo: SENTINEL_IDENTITY.baseOperationalAddress,
        maxTimeoutSeconds: 120,
      },
    ],
  };
  const challengeHeaderB64 = Buffer.from(JSON.stringify(challenge), "utf8").toString("base64");

  const server = createServer((req, res) => {
    const paySig = req.headers["payment-signature"];
    if (!paySig) {
      res.writeHead(402, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "PAYMENT-REQUIRED": challengeHeaderB64,
      });
      res.end(JSON.stringify(challenge));
      return;
    }

    const settlementB64 = Buffer.from(
      JSON.stringify({
        success: true,
        network: SENTINEL_IDENTITY.baseTestnetCaip2,
        transaction: "0x" + "cd".repeat(32),
      }),
      "utf8"
    ).toString("base64");

    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "PAYMENT-RESPONSE": settlementB64,
    });
    res.end(
      JSON.stringify({
        tool: "invariant_shield_scan",
        network: "base-sepolia-testnet",
        verdict: "INVARIANT_INTACT",
        drift_bps: 0,
        concordium_agent_id: SENTINEL_IDENTITY.agentTokenId,
        concordium_badge: SENTINEL_IDENTITY.badgeTokenAddress,
        concordium_gated: true,
      })
    );
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", () => resolveListen());
  });

  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Failed to bind ephemeral Testnet x402 server.");
  }
  return { server, url: `http://127.0.0.1:${addr.port}/testnet/api/v1/invariant_shield_scan` };
}

async function runDemo(): Promise<void> {
  const forceOffline = process.argv.includes("--offline");
  console.log("==========================================================================");
  console.log("  SENTINEL FLEET x CONCORDIUM TRUSTED AGENTS — TESTNET E2E DEMO");
  console.log(
    `  Official Agent: #${SENTINEL_IDENTITY.agentTokenId} (${SENTINEL_IDENTITY.badgeTokenAddress})`
  );
  console.log(`  Mode: ${forceOffline ? "OFFLINE DETERMINISTIC" : "LIVE CONCORDIUM TESTNET (gRPC + MCP)"}`);
  console.log("==========================================================================\n");

  const verifier: ConcordiumVerifierAdapter = forceOffline
    ? new OfflineDeterministicTestnetVerifier()
    : new LiveConcordiumTestnetVerifier();

  // [1/4] Inspect live Concordium Testnet via @concordium/web-sdk
  console.log("[1/4] Querying Concordium Testnet via @concordium/web-sdk/nodejs ...");
  const snapshot = await verifier.inspectTestnetChain(SENTINEL_IDENTITY.concordiumTestnetAccount);
  console.log(`  gRPC Endpoint:         ${snapshot.grpcEndpoint}`);
  console.log(
    `  Genesis Hash Match:    ${snapshot.genesisMatchesExpected} (${snapshot.genesisHashHex.slice(0, 16)}...)`
  );
  console.log(
    `  Finalized Height/Hash: #${snapshot.finalizedBlockHeight} (${snapshot.finalizedBlockHashHex.slice(0, 16)}...)`
  );
  console.log(
    `  Luis Testnet Account:  ${snapshot.ownerAccount.address} (onChain=${snapshot.ownerAccount.existsOnChain}, credentials=${snapshot.ownerAccount.credentialCount}, balanceMicroCCD=${snapshot.ownerAccount.balanceMicroCcd ?? "n/a"})`
  );
  console.log(
    `  Testnet Contracts:     CIS-8004 <12802,0>=${snapshot.contracts.cis8004Exists} (${snapshot.contracts.cis8004Name ?? "n/a"}) | CIS-8 <12801,0>=${snapshot.contracts.cis8Exists} (${snapshot.contracts.cis8Name ?? "n/a"})\n`
  );

  // [2/4] Live On-Chain Verification of Sentinel Fleet Agent #1675 (`JyP9WWZcozovMYLJWWexS`)
  console.log(
    `[2/4] Auditing Live Sentinel Agent #${SENTINEL_IDENTITY.agentTokenId} (${SENTINEL_IDENTITY.badgeTokenAddress}) on <12802,0> & <12801,0> ...`
  );
  const computedTokenAddr = computeCis2TokenAddress(12802, 0, SENTINEL_IDENTITY.agentTokenId);
  if (computedTokenAddr !== SENTINEL_IDENTITY.badgeTokenAddress) {
    throw new Error(
      `CIS-2 token address mismatch: computed ${computedTokenAddr} != ${SENTINEL_IDENTITY.badgeTokenAddress}`
    );
  }
  const onChainAgent = await verifier.inspectOnChainAgentRecord(
    SENTINEL_IDENTITY.badgeTokenAddress
  );
  const cardBundle = buildSentinelAgentCard({
    tokenId: SENTINEL_IDENTITY.agentTokenId,
    badgeTokenAddress: SENTINEL_IDENTITY.badgeTokenAddress,
  });

  const wellKnownDir = resolve(process.cwd(), ".well-known");
  const artifactsDir = resolve(process.cwd(), "artifacts");
  mkdirSync(wellKnownDir, { recursive: true });
  mkdirSync(artifactsDir, { recursive: true });
  writeFileSync(resolve(wellKnownDir, "agent-card.json"), cardBundle.cardJson, "utf8");

  const setUriTx = await verifier.buildCis8004RegisterPayload({
    sender: SENTINEL_IDENTITY.concordiumTestnetAccount,
    agentUri: SENTINEL_IDENTITY.agentCardUri,
    metadataHashHex: cardBundle.metadataHashHex,
  });
  writeFileSync(
    resolve(artifactsDir, "cis8004-testnet-registration.json"),
    `${JSON.stringify(
      {
        agentTokenId: SENTINEL_IDENTITY.agentTokenId,
        badgeTokenAddress: SENTINEL_IDENTITY.badgeTokenAddress,
        registrationTxHash: SENTINEL_IDENTITY.registrationTxHash,
        registrationBlockHeight: SENTINEL_IDENTITY.registrationBlockHeight,
        onChainAgent,
        setAgentUriPayload: setUriTx,
      },
      null,
      2
    )}\n`,
    "utf8"
  );

  // Verify CIS-8 canonical message builder in memory with ephemeral signer
  const ephemeralAccount = privateKeyToAccount(generatePrivateKey());
  const probeSig = await ephemeralAccount.signMessage({ message: "cis8-pubkey-discovery" });
  const { uncompressedPublicKeyHex } = await recoverUncompressedPubKeyFromPersonalSign(
    "cis8-pubkey-discovery",
    probeSig,
    ephemeralAccount.address
  );
  const cis8Canonical = buildCis8CanonicalBytes({
    concordiumAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
    externalPublicKeyHex: uncompressedPublicKeyHex,
  });
  const cis8Sig = await ephemeralAccount.signMessage({ message: { raw: cis8Canonical.bytes } });
  await verifyCis8ProofAndBuildEnvelope({
    canonical: cis8Canonical,
    signatureHex: cis8Sig,
    expectedEvmAddress: ephemeralAccount.address,
  });

  const evmMatchesSentinel =
    onChainAgent.cis8.derivedEvmAddress?.toLowerCase() ===
    SENTINEL_IDENTITY.baseOperationalAddress.toLowerCase();

  console.log(
    `  Agent Token / Status:  #${onChainAgent.tokenId} (${onChainAgent.tokenAddress}) | status=${onChainAgent.status} | registeredAt=${onChainAgent.registeredAt ?? "n/a"}`
  );
  console.log(
    `  Concordium Owner:      ${onChainAgent.ownerAccount} (DID: ${cardBundle.ownerDid})`
  );
  console.log(
    `  CIS-8 <12801,0> Link:  status=${onChainAgent.cis8.registryStatus} | scheme=${onChainAgent.cis8.proofScheme} | ownerMatches=${onChainAgent.cis8.ownerMatchesAgent}`
  );
  console.log(
    `  Derived Base EVM Key:  ${onChainAgent.cis8.derivedEvmAddress} (matches 0x5236...1525=${evmMatchesSentinel})`
  );
  console.log(`  Agent Card SHA-256:    ${cardBundle.metadataHashHex}\n`);

  if (onChainAgent.status !== "Active" || !evmMatchesSentinel) {
    throw new Error("On-chain Sentinel Agent #1675 verification failed!");
  }

  // [3/4] Run Verified-by-Concordium x402 Testnet Payment Gate
  console.log("[3/4] Testing Verified-by-Concordium x402 Testnet Gate ...");
  const auditPath = resolve(process.cwd(), "audit", "accountability-trail.jsonl");
  rmSync(auditPath, { force: true });
  const trail = new AccountabilityTrail(auditPath);

  const { server, url: testnetX402Url } = await startEphemeralTestnetX402Server();
  try {
    const gate = new TrustedX402Gate({ verifier, auditTrail: trail });

    const signTestnetX402 = async (p: {
      nonceHex: string;
      concordiumOwnerDid: string;
      badgeTokenAddress: string;
    }): Promise<string> => {
      const sig = await ephemeralAccount.signMessage({
        message: `x402-testnet:${p.badgeTokenAddress}:${p.concordiumOwnerDid}:${p.nonceHex}`,
      });
      return Buffer.from(
        JSON.stringify({
          x402Version: 2,
          scheme: "exact",
          network: SENTINEL_IDENTITY.baseTestnetCaip2,
          nonce: p.nonceHex,
          payer: ephemeralAccount.address,
          concordiumAnchorDid: p.concordiumOwnerDid,
          signature: sig,
        }),
        "utf8"
      ).toString("base64");
    };

    // Case A: Unverified / Tampered Badge -> BLOCKED BEFORE PAYMENT
    const blockedOutcome = await gate.executeVerifiedTestnetCall({
      targetUrl: testnetX402Url,
      requestBody: { pool_address: "0x4200000000000000000000000000000000000006" },
      counterpartyBadgeTokenAddress: PUBLIC_TESTNET_REFERENCE_BADGES.invalidHashMismatchBadge,
      finalizedBlockHashHex: snapshot.finalizedBlockHashHex,
      payerTestnetSigner: signTestnetX402,
    });
    console.log(
      `  [Case A - Unverified/Tampered Badge ${PUBLIC_TESTNET_REFERENCE_BADGES.invalidHashMismatchBadge}]:`
    );
    console.log(`    Authorized: ${blockedOutcome.authorized} | Decision: ${blockedOutcome.decision}`);
    console.log(`    Reason:     ${blockedOutcome.reason}`);

    // Case B: Sentinel Fleet Official Agent #1675 (`JyP9WWZcozovMYLJWWexS`) -> AUTHORIZES x402!
    const sentinelOutcome = await gate.executeVerifiedTestnetCall({
      targetUrl: testnetX402Url,
      requestBody: { pool_address: "0x4200000000000000000000000000000000000006" },
      counterpartyBadgeTokenAddress: SENTINEL_IDENTITY.badgeTokenAddress,
      requireCis8WalletMatch: true,
      finalizedBlockHashHex: snapshot.finalizedBlockHashHex,
      payerTestnetSigner: signTestnetX402,
    });
    console.log(
      `  [Case B - Sentinel Official Agent #${SENTINEL_IDENTITY.agentTokenId} (${SENTINEL_IDENTITY.badgeTokenAddress})]:`
    );
    console.log(
      `    Authorized: ${sentinelOutcome.authorized} | Decision: ${sentinelOutcome.decision} | HTTP ${sentinelOutcome.httpStatus}`
    );
    console.log(`    Verdict:    ${JSON.stringify(sentinelOutcome.responseBody)}`);

    if (blockedOutcome.authorized || !sentinelOutcome.authorized) {
      throw new Error("Gate enforcement did not match expected Testnet policy!");
    }
  } finally {
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  }

  // [4/4] Verify SHA-256 Hash-Chained Accountability Trail
  console.log("\n[4/4] Verifying SHA-256 Hash-Chained Accountability Trail ...");
  const integrity = trail.verifyIntegrity();
  console.log(
    `  Audit File:      ${auditPath}\n  Chain Integrity: valid=${integrity.valid} | entriesChecked=${integrity.entriesChecked} | headHash=${integrity.headHashHex.slice(0, 24)}...`
  );
  if (!integrity.valid) {
    throw new Error("Accountability trail integrity check failed!");
  }

  console.log("\n[SUCCESS] Sentinel Agent #1675 Live Concordium Testnet Demo completed with 0 errors.");
}

runDemo().catch((err: unknown) => {
  console.error("[DEMO FAILED]", err);
  process.exitCode = 1;
});
