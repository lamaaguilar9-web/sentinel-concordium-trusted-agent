/**
 * Official `@concordium/web-sdk` + Concordium Agent Registry MCP Verifier (Testnet).
 *
 * Combines:
 * 1. Direct L1 Concordium Testnet gRPC verification (`grpc.testnet.concordium.com:20000` TLS)
 *    via `@concordium/web-sdk/nodejs` (`ConcordiumGRPCNodeClient`, `AccountAddress`, `ContractAddress`)
 * 2. Official Concordium Agent Registry MCP Server (`https://agent-registry-mcp.concordium.com/mcp`)
 *    for CIS-8004 badge verification (`check_badge`), SHA-256 card hash checks, and payload building.
 */

import { AccountAddress, ContractAddress } from "@concordium/web-sdk";
import { ConcordiumGRPCNodeClient, credentials } from "@concordium/web-sdk/nodejs";
import { CONCORDIUM_TESTNET, SENTINEL_IDENTITY } from "./constants.js";

export interface ConcordiumTestnetChainSnapshot {
  network: "testnet";
  grpcEndpoint: string;
  genesisHashHex: string;
  genesisMatchesExpected: boolean;
  finalizedBlockHashHex: string;
  finalizedBlockHeight: string;
  ownerAccount: {
    address: string;
    existsOnChain: boolean;
    balanceMicroCcd: string | null;
    credentialCount: number;
  };
  contracts: {
    cis8004Exists: boolean;
    cis8004Name: string | null;
    cis8Exists: boolean;
    cis8Name: string | null;
  };
}

export interface BadgeVerificationReport {
  badgeIdOrAccount: string;
  tokenAddress: string | null;
  tokenId: number | null;
  ownerAccount: string | null;
  statusActive: boolean;
  onChainMetadataHashHex: string | null;
  cardSha256Hex: string | null;
  hashMatchesOnChain: boolean;
  badgeWellFormed: boolean;
  badgeValid: boolean;
  externalReference: {
    namespace: string | null;
    identifier: string | null;
  };
  issues: Array<{ severity: string; field: string; message: string }>;
}

export interface AgentRegistryMcpBuildRegisterResult {
  network: string;
  contract_address: { index: number; subindex: number };
  receive_name: string;
  parameter_hex: string;
  parameter_json: Record<string, unknown>;
  suggested_energy: number;
  sender: string;
}

export interface ConcordiumVerifierAdapter {
  inspectTestnetChain(ownerAccount?: string): Promise<ConcordiumTestnetChainSnapshot>;
  verifyConcordiumBadge(badgeTokenOrAccount: string): Promise<BadgeVerificationReport>;
  buildCis8004RegisterPayload(params: {
    sender: string;
    agentUri: string;
    metadataHashHex: string;
  }): Promise<AgentRegistryMcpBuildRegisterResult>;
}

function normalizeHexHash(val: unknown): string {
  if (typeof val === "string") {
    return val.replace(/^0x/i, "").toLowerCase();
  }
  if (val && typeof val === "object") {
    const maybeBuffer = (val as { buffer?: Uint8Array }).buffer;
    if (maybeBuffer instanceof Uint8Array) {
      return Buffer.from(maybeBuffer).toString("hex").toLowerCase();
    }
    const str = String(val);
    if (/^[0-9a-fA-F]{64}$/.test(str)) {
      return str.toLowerCase();
    }
  }
  return "";
}

export class LiveConcordiumTestnetVerifier implements ConcordiumVerifierAdapter {
  private readonly grpcHost: string;
  private readonly grpcPort: number;
  private readonly mcpUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options?: {
    grpcHost?: string;
    grpcPort?: number;
    mcpUrl?: string;
    fetchImpl?: typeof fetch;
  }) {
    this.grpcHost = options?.grpcHost ?? CONCORDIUM_TESTNET.grpcHost;
    this.grpcPort = options?.grpcPort ?? CONCORDIUM_TESTNET.grpcPort;
    this.mcpUrl = options?.mcpUrl ?? CONCORDIUM_TESTNET.agentRegistryMcpUrl;
    this.fetchImpl = options?.fetchImpl ?? fetch;
  }

  public async callRegistryMcpTool<T>(
    toolName: string,
    args: Record<string, unknown>
  ): Promise<T> {
    const resp = await this.fetchImpl(this.mcpUrl, {
      method: "POST",
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: Date.now(),
        method: "tools/call",
        params: {
          name: toolName,
          arguments: args,
        },
      }),
    });

    if (!resp.ok) {
      throw new Error(`Concordium Agent Registry MCP HTTP ${resp.status} on ${toolName}`);
    }

    const rpcBody = (await resp.json()) as {
      result?: { isError?: boolean; content?: Array<{ text?: string }> };
      error?: { message?: string };
    };

    if (rpcBody.error) {
      throw new Error(`MCP JSON-RPC error (${toolName}): ${rpcBody.error.message ?? "unknown"}`);
    }
    const textPayload = rpcBody.result?.content?.[0]?.text ?? "";
    if (rpcBody.result?.isError) {
      throw new Error(`MCP tool error (${toolName}): ${textPayload}`);
    }

    return JSON.parse(textPayload) as T;
  }

  public async inspectTestnetChain(
    ownerAccount: string = SENTINEL_IDENTITY.concordiumTestnetAccount
  ): Promise<ConcordiumTestnetChainSnapshot> {
    const client = new ConcordiumGRPCNodeClient(
      this.grpcHost,
      this.grpcPort,
      credentials.createSsl(),
      { timeout: 15_000 }
    );

    const consensus = await client.getConsensusStatus();
    const genesisHashHex = normalizeHexHash(consensus.genesisBlock);
    const finalizedBlockHashHex = normalizeHexHash(consensus.lastFinalizedBlock);
    const finalizedBlockHeight = String(consensus.lastFinalizedBlockHeight);

    let existsOnChain = false;
    let balanceMicroCcd: string | null = null;
    let credentialCount = 0;

    try {
      const accAddr = AccountAddress.fromBase58(ownerAccount);
      const accInfo = await client.getAccountInfo(accAddr);
      existsOnChain = true;
      balanceMicroCcd = String(accInfo.accountAmount.microCcdAmount);
      credentialCount = Object.keys(accInfo.accountCredentials ?? {}).length;
    } catch {
      existsOnChain = false;
    }

    let cis8004Exists = false;
    let cis8004Name: string | null = null;
    try {
      const info8004 = await client.getInstanceInfo(
        ContractAddress.create(
          CONCORDIUM_TESTNET.contracts.cis8004AgentRegistry.index,
          CONCORDIUM_TESTNET.contracts.cis8004AgentRegistry.subindex
        )
      );
      cis8004Exists = true;
      cis8004Name = info8004.name.value;
    } catch {
      cis8004Exists = false;
    }

    let cis8Exists = false;
    let cis8Name: string | null = null;
    try {
      const info8 = await client.getInstanceInfo(
        ContractAddress.create(
          CONCORDIUM_TESTNET.contracts.cis8ExternalKeyRegistry.index,
          CONCORDIUM_TESTNET.contracts.cis8ExternalKeyRegistry.subindex
        )
      );
      cis8Exists = true;
      cis8Name = info8.name.value;
    } catch {
      cis8Exists = false;
    }

    return {
      network: "testnet",
      grpcEndpoint: `${this.grpcHost}:${this.grpcPort}`,
      genesisHashHex,
      genesisMatchesExpected: genesisHashHex === CONCORDIUM_TESTNET.genesisHashHex,
      finalizedBlockHashHex,
      finalizedBlockHeight,
      ownerAccount: {
        address: ownerAccount,
        existsOnChain,
        balanceMicroCcd,
        credentialCount,
      },
      contracts: {
        cis8004Exists,
        cis8004Name,
        cis8Exists,
        cis8Name,
      },
    };
  }

  public async verifyConcordiumBadge(
    badgeTokenOrAccount: string
  ): Promise<BadgeVerificationReport> {
    const raw = await this.callRegistryMcpTool<Record<string, unknown>>("check_badge", {
      id: badgeTokenOrAccount,
      network: "testnet",
    });

    // Account-level response has `agents: [...]`; single-badge response has `badge_valid` at top-level.
    const targetRecord: Record<string, unknown> = Array.isArray(raw.agents)
      ? ((raw.agents[0] as Record<string, unknown> | undefined) ?? {})
      : raw;

    const onChain = (targetRecord.on_chain as Record<string, unknown> | undefined) ?? {};
    const checks = (targetRecord.checks as Record<string, boolean> | undefined) ?? {};
    const extRef =
      (onChain.external_reference as
        | { key?: { namespace?: string; public_key_hex?: string }; identifier?: string }
        | undefined) ?? {};

    const issuesRaw = Array.isArray(targetRecord.issues) ? targetRecord.issues : [];
    const issues = issuesRaw.map((item) => {
      const rec = item as Record<string, unknown>;
      return {
        severity: String(rec.severity ?? "error"),
        field: String(rec.field ?? "badge"),
        message: String(rec.message ?? "Badge validation check failed"),
      };
    });

    return {
      badgeIdOrAccount: badgeTokenOrAccount,
      tokenAddress:
        typeof targetRecord.token_address === "string" ? targetRecord.token_address : null,
      tokenId: typeof targetRecord.token_id === "number" ? targetRecord.token_id : null,
      ownerAccount:
        typeof onChain.owner_account === "string" ? onChain.owner_account : null,
      statusActive: Boolean(checks.status_active),
      onChainMetadataHashHex:
        typeof onChain.metadata_hash_hex === "string" ? onChain.metadata_hash_hex : null,
      cardSha256Hex:
        typeof targetRecord.card_sha256 === "string" ? targetRecord.card_sha256 : null,
      hashMatchesOnChain: Boolean(checks.hash_matches_on_chain),
      badgeWellFormed: Boolean(checks.badge_well_formed),
      badgeValid: Boolean(targetRecord.badge_valid),
      externalReference: {
        namespace: extRef.key?.namespace ?? null,
        identifier: extRef.identifier ?? extRef.key?.public_key_hex ?? null,
      },
      issues,
    };
  }

  public async buildCis8004RegisterPayload(params: {
    sender: string;
    agentUri: string;
    metadataHashHex: string;
  }): Promise<AgentRegistryMcpBuildRegisterResult> {
    return this.callRegistryMcpTool<AgentRegistryMcpBuildRegisterResult>("build_register", {
      network: "testnet",
      sender: params.sender,
      agent_uri: params.agentUri,
      metadata_hash_hex: params.metadataHashHex,
    });
  }
}
