/**
 * CLI generator writing Sentinel Fleet's CIS-8004 / ERC-8004 Agent Card (`.well-known/agent-card.json`)
 * and Testnet registration payload manifest (`artifacts/cis8004-testnet-registration.json`).
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildSentinelAgentCard } from "../agentCard.js";
import { CONCORDIUM_TESTNET, SENTINEL_IDENTITY } from "../constants.js";
import { LiveConcordiumTestnetVerifier } from "../concordiumVerifier.js";

async function main(): Promise<void> {
  const tokenIdRaw = process.env.CONCORDIUM_AGENT_TOKEN_ID?.trim();
  const tokenId = tokenIdRaw ? Number(tokenIdRaw) : null;
  const badgeOverride = process.env.CONCORDIUM_BADGE_TOKEN_ADDRESS?.trim() || null;

  const built = buildSentinelAgentCard({
    tokenId,
    badgeTokenAddress: badgeOverride,
  });

  const wellKnownDir = resolve(process.cwd(), ".well-known");
  const artifactsDir = resolve(process.cwd(), "artifacts");
  mkdirSync(wellKnownDir, { recursive: true });
  mkdirSync(artifactsDir, { recursive: true });

  const cardPath = resolve(wellKnownDir, "agent-card.json");
  writeFileSync(cardPath, built.cardJson, "utf8");

  let mcpRegisterTx: unknown = null;
  try {
    const verifier = new LiveConcordiumTestnetVerifier();
    mcpRegisterTx = await verifier.buildCis8004RegisterPayload({
      sender: SENTINEL_IDENTITY.concordiumTestnetAccount,
      agentUri: SENTINEL_IDENTITY.agentCardUri,
      metadataHashHex: built.metadataHashHex,
    });
  } catch {
    mcpRegisterTx = {
      note: "Offline generation — run online or use `npm run wallet:serve` to fetch wire-hex from Concordium Agent Registry MCP.",
    };
  }

  const registrationManifest = {
    generatedAtIso: new Date().toISOString(),
    network: CONCORDIUM_TESTNET.networkId,
    concordiumOwnerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
    ownerDid: built.ownerDid,
    baseOperationalAddress: SENTINEL_IDENTITY.baseOperationalAddress,
    agentCardUri: SENTINEL_IDENTITY.agentCardUri,
    agentCardSha256Hex: built.metadataHashHex,
    contracts: CONCORDIUM_TESTNET.contracts,
    cis8004RegisterTransaction: mcpRegisterTx,
  };

  const manifestPath = resolve(artifactsDir, "cis8004-testnet-registration.json");
  writeFileSync(manifestPath, `${JSON.stringify(registrationManifest, null, 2)}\n`, "utf8");

  console.log(`[OK] Wrote CIS-8004 / ERC-8004 Agent Card -> ${cardPath}`);
  console.log(`[OK] Agent Card SHA-256 (metadata_hash_hex): ${built.metadataHashHex}`);
  console.log(`[OK] Wrote Testnet registration manifest -> ${manifestPath}`);
}

main().catch((err: unknown) => {
  console.error("[ERROR]", err);
  process.exitCode = 1;
});
