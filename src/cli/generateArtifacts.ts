/**
 * CLI generator writing Sentinel Fleet's CIS-8004 / ERC-8004 Agent Card (`.well-known/agent-card.json`)
 * for official minted Agent #1675 (`JyP9WWZcozovMYLJWWexS`) and the `setAgentURI` payload manifest.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildSentinelAgentCard } from "../agentCard.js";
import { CONCORDIUM_TESTNET, SENTINEL_IDENTITY } from "../constants.js";
import { LiveConcordiumTestnetVerifier } from "../concordiumVerifier.js";

async function main(): Promise<void> {
  const built = buildSentinelAgentCard({
    tokenId: SENTINEL_IDENTITY.agentTokenId,
    badgeTokenAddress: SENTINEL_IDENTITY.badgeTokenAddress,
  });

  const wellKnownDir = resolve(process.cwd(), ".well-known");
  const artifactsDir = resolve(process.cwd(), "artifacts");
  mkdirSync(wellKnownDir, { recursive: true });
  mkdirSync(artifactsDir, { recursive: true });

  const cardPath = resolve(wellKnownDir, "agent-card.json");
  writeFileSync(cardPath, built.cardJson, "utf8");

  let setAgentUriTx: unknown = null;
  try {
    const verifier = new LiveConcordiumTestnetVerifier();
    setAgentUriTx = await verifier.buildCis8004RegisterPayload({
      sender: SENTINEL_IDENTITY.concordiumTestnetAccount,
      agentUri: SENTINEL_IDENTITY.agentCardUri,
      metadataHashHex: built.metadataHashHex,
    });
  } catch {
    setAgentUriTx = {
      note: "Offline generation — run online to fetch wire-hex setAgentURI payload from Concordium Agent Registry MCP.",
    };
  }

  const registrationManifest = {
    generatedAtIso: new Date().toISOString(),
    network: CONCORDIUM_TESTNET.networkId,
    agentTokenId: SENTINEL_IDENTITY.agentTokenId,
    badgeTokenAddress: SENTINEL_IDENTITY.badgeTokenAddress,
    concordiumOwnerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
    ownerDid: built.ownerDid,
    baseOperationalAddress: SENTINEL_IDENTITY.baseOperationalAddress,
    registrationTxHash: SENTINEL_IDENTITY.registrationTxHash,
    registrationBlockHeight: SENTINEL_IDENTITY.registrationBlockHeight,
    agentCardUri: SENTINEL_IDENTITY.agentCardUri,
    agentCardSha256Hex: built.metadataHashHex,
    contracts: CONCORDIUM_TESTNET.contracts,
    cis8004SetAgentUriTransaction: setAgentUriTx,
  };

  const manifestPath = resolve(artifactsDir, "cis8004-testnet-registration.json");
  writeFileSync(manifestPath, `${JSON.stringify(registrationManifest, null, 2)}\n`, "utf8");

  console.log(
    `[OK] Wrote CIS-8004 / ERC-8004 Agent Card (#${SENTINEL_IDENTITY.agentTokenId} / ${SENTINEL_IDENTITY.badgeTokenAddress}) -> ${cardPath}`
  );
  console.log(`[OK] Agent Card SHA-256 (metadata_hash_hex): ${built.metadataHashHex}`);
  console.log(`[OK] Wrote Testnet manifest -> ${manifestPath}`);
}

main().catch((err: unknown) => {
  console.error("[ERROR]", err);
  process.exitCode = 1;
});
