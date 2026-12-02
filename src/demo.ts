/**
 * End-to-End Reproducible Demo — Sentinel Fleet x Concordium Trusted Agents Hackathon (Testnet)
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
  LiveConcordiumTestnetVerifier,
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
      finalizedBlockHashHex: "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00",
      finalizedBlockHeight: "43850000",
      ownerAccount: {
        address: ownerAccount,
        existsOnChain: true,
        balanceMicroCcd: "1000000000",
        credentialCount: 1,
      },
      contracts: {
        cis8004Exists: true,
        cis8004Name: "init_cis8004_agent_registry",
        cis8Exists: true,
        cis8Name: "init_cis8_external_key_registry",
      },
    };
  }

  public async verifyConcordiumBadge(badgeTokenOrAccount: string): Promise<BadgeVerificationReport> {
    if (badgeTokenOrAccount === PUBLIC_TESTNET_REFERENCE_BADGES.invalidHashMismatchBadge) {
      return {
        badgeIdOrAccount: badgeTokenOrAccount,
        tokenAddress: badgeTokenOrAccount,
        tokenId: 1668,
        ownerAccount: "47fqitGWxrbkijJrtLTmX2R1DGHoCJzTt5Sha1nkmXxQzWoU47",
        statusActive: true,
        onChainMetadataHashHex: "aaaa".repeat(16),
        cardSha256Hex: "bbbb".repeat(16),
        hashMatchesOnChain: false,
        badgeWellFormed: false,
        badgeValid: false,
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
      tokenId: 1667,
      ownerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
      statusActive: true,
      onChainMetadataHashHex: "dd3b4dddd5cd795f".repeat(4),
      cardSha256Hex: "dd3b4dddd5cd795f".repeat(4),
      hashMatchesOnChain: true,
      badgeWellFormed: true,
      badgeValid: true,
      externalReference: {
        namespace: SENTINEL_IDENTITY.baseTestnetCaip2,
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
      receive_name: "CIS-8004.register",
      parameter_hex: `01${Buffer.from(params.agentUri, "utf8").toString("hex")}${params.metadataHashHex}`,
      parameter_json: {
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
  console.log(`  Mode: ${forceOffline ? "OFFLINE DETERMINISTIC" : "LIVE CONCORDIUM TESTNET (gRPC + MCP)"}`);
  console.log("==========================================================================\n");

  const verifier: ConcordiumVerifierAdapter = forceOffline
    ? new OfflineDeterministicTestnetVerifier()
    : new LiveConcordiumTestnetVerifier();

  // [1/4] Inspect live Concordium Testnet via @concordium/web-sdk
  console.log("[1/4] Querying Concordium Testnet via @concordium/web-sdk/nodejs ...");
  const snapshot = await verifier.inspectTestnetChain(SENTINEL_IDENTITY.concordiumTestnetAccount);
  console.log(`  gRPC Endpoint:         ${snapshot.grpcEndpoint}`);
  console.log(`  Genesis Hash Match:    ${snapshot.genesisMatchesExpected} (${snapshot.genesisHashHex.slice(0, 16)}...)`);
  console.log(`  Finalized Height/Hash: #${snapshot.finalizedBlockHeight} (${snapshot.finalizedBlockHashHex.slice(0, 16)}...)`);
  console.log(
    `  Luis Testnet Account:  ${snapshot.ownerAccount.address} (onChain=${snapshot.ownerAccount.existsOnChain}, credentials=${snapshot.ownerAccount.credentialCount}, balanceMicroCCD=${snapshot.ownerAccount.balanceMicroCcd ?? "n/a"})`
  );
  console.log(
    `  Testnet Contracts:     CIS-8004 <12802,0>=${snapshot.contracts.cis8004Exists} (${snapshot.contracts.cis8004Name ?? "n/a"}) | CIS-8 <12801,0>=${snapshot.contracts.cis8Exists} (${snapshot.contracts.cis8Name ?? "n/a"})\n`
  );

  // [2/4] Build Sentinel Fleet CIS-8004 / ERC-8004 Agent Card & CIS-8 External Key Link Proof
  console.log("[2/4] Building CIS-8004/ERC-8004 Agent Card + CIS-8 External Key Binding ...");
  const previewBadge = computeCis2TokenAddress(12802, 0, 42);
  const cardBundle = buildSentinelAgentCard();

  const wellKnownDir = resolve(process.cwd(), ".well-known");
  const artifactsDir = resolve(process.cwd(), "artifacts");
  mkdirSync(wellKnownDir, { recursive: true });
  mkdirSync(artifactsDir, { recursive: true });
  writeFileSync(resolve(wellKnownDir, "agent-card.json"), cardBundle.cardJson, "utf8");

  const registerTx = await verifier.buildCis8004RegisterPayload({
    sender: SENTINEL_IDENTITY.concordiumTestnetAccount,
    agentUri: SENTINEL_IDENTITY.agentCardUri,
    metadataHashHex: cardBundle.metadataHashHex,
  });
  writeFileSync(
    resolve(artifactsDir, "cis8004-testnet-registration.json"),
    `${JSON.stringify(registerTx, null, 2)}\n`,
    "utf8"
  );

  // Demonstrate exact 249-byte CIS-8 canonical binding proof using an ephemeral in-memory Testnet key
  // (discarded immediately; Luis's real 0x5236...BE11525 signs strictly via Browser Wallet).
  const ephemeralKey = generatePrivateKey();
  const ephemeralAccount = privateKeyToAccount(ephemeralKey);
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
  const cis8Sig = await ephemeralAccount.signMessage({
    message: { raw: cis8Canonical.bytes },
  });
  const cis8Verified = await verifyCis8ProofAndBuildEnvelope({
    canonical: cis8Canonical,
    signatureHex: cis8Sig,
    expectedEvmAddress: ephemeralAccount.address,
  });

  console.log(`  Owner W3C DID:         ${cardBundle.ownerDid}`);
  console.log(`  Operational Base Addr: ${SENTINEL_IDENTITY.baseOperationalAddress}`);
  console.log(`  Sample Token Addr #42: ${previewBadge}`);
  console.log(`  Agent Card SHA-256:    ${cardBundle.metadataHashHex}`);
  console.log(`  CIS-8004.register hex: ${registerTx.parameter_hex.slice(0, 48)}... (${registerTx.parameter_hex.length / 2} B)`);
  console.log(
    `  CIS-8 Canonical Proof: ${cis8Canonical.byteLength} bytes (${cis8Canonical.prefixUtf8}) -> EIP-191 verified (${cis8Verified.cis8RegisterEnvelope.receive_name})\n`
  );

  // [3/4] Run Verified-by-Concordium x402 Testnet Payment Gate (Block Tampered vs Authorize Valid)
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

    // Case A: Tampered / invalid badge on Concordium Testnet -> MUST BLOCK BEFORE SIGNING x402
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

    // Case B: Verified Active Badge on Concordium Testnet -> AUTHORIZES Testnet x402 call!
    const authorizedOutcome = await gate.executeVerifiedTestnetCall({
      targetUrl: testnetX402Url,
      requestBody: { pool_address: "0x4200000000000000000000000000000000000006" },
      counterpartyBadgeTokenAddress: PUBLIC_TESTNET_REFERENCE_BADGES.validActiveBadge,
      expectedCis8EvmAddress: SENTINEL_IDENTITY.baseOperationalAddress,
      requireCis8WalletMatch: true,
      finalizedBlockHashHex: snapshot.finalizedBlockHashHex,
      payerTestnetSigner: signTestnetX402,
    });
    console.log(
      `  [Case B - Verified by Concordium Badge ${PUBLIC_TESTNET_REFERENCE_BADGES.validActiveBadge}]:`
    );
    console.log(
      `    Authorized: ${authorizedOutcome.authorized} | Decision: ${authorizedOutcome.decision} | HTTP ${authorizedOutcome.httpStatus}`
    );
    console.log(`    Verdict:    ${JSON.stringify(authorizedOutcome.responseBody)}`);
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

  console.log("\n[SUCCESS] Concordium Testnet Trusted Agent E2E Demo completed with 0 errors.");
}

runDemo().catch((err: unknown) => {
  console.error("[DEMO FAILED]", err);
  process.exitCode = 1;
});
