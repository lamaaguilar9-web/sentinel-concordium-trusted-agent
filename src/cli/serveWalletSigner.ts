/**
 * Localhost Browser-Wallet Signing Assistant (`http://127.0.0.1:4173`).
 * Zero private keys on disk or server: prepares canonical CIS-8004 & CIS-8 Testnet payloads
 * so signatures happen strictly inside Concordium Browser Wallet & MetaMask/Rabby extensions.
 */

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildSentinelAgentCard } from "../agentCard.js";
import {
  buildCis8CanonicalBytes,
  recoverUncompressedPubKeyFromPersonalSign,
  verifyCis8ProofAndBuildEnvelope,
} from "../cis8Linker.js";
import { LiveConcordiumTestnetVerifier } from "../concordiumVerifier.js";
import { CONCORDIUM_TESTNET, SENTINEL_IDENTITY } from "../constants.js";

const PORT = Number(process.env.SIGNER_PORT ?? "4173");

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? "/";
  const builtCard = buildSentinelAgentCard();
  const verifier = new LiveConcordiumTestnetVerifier();

  if (req.method === "GET" && (url === "/" || url === "/index.html")) {
    const html = readFileSync(resolve(process.cwd(), "wallet-signer", "index.html"), "utf8");
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(html);
    return;
  }

  if (req.method === "GET" && url === "/.well-known/agent-card.json") {
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(builtCard.cardJson);
    return;
  }

  if (req.method === "GET" && url === "/api/config") {
    sendJson(res, 200, {
      network: CONCORDIUM_TESTNET.networkId,
      concordiumAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
      baseAddress: SENTINEL_IDENTITY.baseOperationalAddress,
      agentCardUri: SENTINEL_IDENTITY.agentCardUri,
      metadataHashHex: builtCard.metadataHashHex,
      contracts: CONCORDIUM_TESTNET.contracts,
    });
    return;
  }

  if (req.method === "POST" && url === "/api/build-cis8004-register") {
    try {
      const body = await readJsonBody(req);
      const sender = String(body.sender ?? SENTINEL_IDENTITY.concordiumTestnetAccount);
      const txPayload = await verifier.buildCis8004RegisterPayload({
        sender,
        agentUri: SENTINEL_IDENTITY.agentCardUri,
        metadataHashHex: builtCard.metadataHashHex,
      });
      sendJson(res, 200, txPayload);
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
    return;
  }

  if (req.method === "POST" && url === "/api/prepare-cis8-canonical") {
    try {
      const body = await readJsonBody(req);
      const probeMessage = String(body.probeMessage ?? "");
      const probeSignature = String(body.probeSignature ?? "");
      const evmAddress = String(body.evmAddress ?? SENTINEL_IDENTITY.baseOperationalAddress);

      const { uncompressedPublicKeyHex, recoveredAddress } =
        await recoverUncompressedPubKeyFromPersonalSign(probeMessage, probeSignature, evmAddress);

      const canonical = buildCis8CanonicalBytes({
        concordiumAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
        externalPublicKeyHex: uncompressedPublicKeyHex,
      });

      sendJson(res, 200, {
        recoveredAddress,
        uncompressedPublicKeyHex,
        bytesHex: canonical.bytesHex,
        byteLength: canonical.byteLength,
      });
    } catch (err) {
      sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
    }
    return;
  }

  if (req.method === "POST" && url === "/api/build-cis8-register") {
    try {
      const body = await readJsonBody(req);
      const uncompressedPublicKeyHex = String(body.uncompressedPublicKeyHex ?? "");
      const signatureHex = String(body.signatureHex ?? "");
      const evmAddress = String(body.evmAddress ?? SENTINEL_IDENTITY.baseOperationalAddress);

      const canonical = buildCis8CanonicalBytes({
        concordiumAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
        externalPublicKeyHex: uncompressedPublicKeyHex,
      });
      const verified = await verifyCis8ProofAndBuildEnvelope({
        canonical,
        signatureHex,
        expectedEvmAddress: evmAddress,
      });

      const mcpBuilt = await verifier.callRegistryMcpTool<Record<string, unknown>>(
        "build_cis8_register",
        {
          network: "testnet",
          sender: SENTINEL_IDENTITY.concordiumTestnetAccount,
          external_key: verified.cis8RegisterEnvelope.external_key,
          proof: verified.cis8RegisterEnvelope.proof,
          metadata: verified.cis8RegisterEnvelope.metadata,
        }
      );

      sendJson(res, 200, { verified, mcpBuilt });
    } catch (err) {
      sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
    }
    return;
  }

  sendJson(res, 404, { error: "Not found" });
}

const server = createServer((req, res) => {
  void handleRequest(req, res);
});

server.listen(PORT, "127.0.0.1", () => {
  console.log("=====================================================================");
  console.log("  Sentinel Fleet — Concordium Testnet Browser Wallet Signer");
  console.log(`  Open in Chrome/Brave (with Concordium Wallet): http://127.0.0.1:${PORT}`);
  console.log(`  Concordium Testnet Account: ${SENTINEL_IDENTITY.concordiumTestnetAccount}`);
  console.log(`  Sentinel Base Key:          ${SENTINEL_IDENTITY.baseOperationalAddress}`);
  console.log("  Zero private keys stored or accepted on server.");
  console.log("=====================================================================");
});
