/**
 * Verified Concordium Testnet & Sentinel Fleet constants.
 * Strictly public identifiers — zero private keys or mnemonics.
 */

export const CONCORDIUM_TESTNET = {
  networkId: "testnet" as const,
  networkName: "Concordium TestNet",
  grpcHost: process.env.CONCORDIUM_GRPC_HOST ?? "grpc.testnet.concordium.com",
  grpcPort: Number(process.env.CONCORDIUM_GRPC_PORT ?? "20000"),
  genesisHashHex: "4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796",
  caip2ChainId: "ccd:4221332d34e1694168c2a0c0b3fd0f27",
  agentRegistryMcpUrl:
    process.env.CONCORDIUM_AGENT_REGISTRY_MCP_URL ??
    "https://agent-registry-mcp.concordium.com/mcp",
  badgeCheckRestBaseUrl: "https://agent-registry-mcp.concordium.com/v1/badge-check",
  portalUrl: "https://agent-registry.concordium.com",
  explorerBaseUrl: "https://testnet.ccdscan.io",
  contracts: {
    cis8004AgentRegistry: { index: 12802, subindex: 0 },
    cis8ExternalKeyRegistry: { index: 12801, subindex: 0 },
  },
} as const;

/** Reference Mainnet constants for the documented Mainnet Path (never invoked by Testnet scripts). */
export const CONCORDIUM_MAINNET_REFERENCE = {
  networkId: "mainnet" as const,
  grpcHost: "grpc.mainnet.concordium.software",
  grpcPort: 20000,
  genesisHashHex: "9dd9ca4d19e9393877d2c44b70f89acbfc0883c2243e5eeaecc0d1cd0503f478",
  caip2ChainId: "ccd:9dd9ca4d19e9393877d2c44b70f89acb",
  contracts: {
    cis8004AgentRegistry: { index: 10082, subindex: 0 },
    cis8ExternalKeyRegistry: { index: 10081, subindex: 0 },
  },
} as const;

export const SENTINEL_IDENTITY = {
  concordiumTestnetAccount:
    process.env.CONCORDIUM_OWNER_ACCOUNT ??
    "3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ",
  baseOperationalAddress:
    process.env.SENTINEL_BASE_ADDRESS ??
    "0x5236AB695CFF69D48b4B4bD5d838E8450BE11525",
  baseTestnetCaip2: "eip155:84532", // Base Sepolia Testnet for Testnet x402 flows
  baseMainnetCaip2: "eip155:8453", // Base Mainnet operational identity namespace
  baseSepoliaUsdcAsset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  agentCardUri:
    process.env.SENTINEL_AGENT_CARD_URI ??
    "https://sentinelfleet.tech/.well-known/agent-card.json",
  organizationName: "Sentinel Fleet Technologies",
  websiteUrl: "https://sentinelfleet.tech",
  documentationUrl: "https://api.sentinelfleet.tech/llms.txt",
} as const;

export const CONCORDIUM_BADGE_EXTENSION_URI =
  "https://docs.concordium.com/a2a-extensions/concordium-badge/v1";

/** Live public Concordium Testnet reference badges used for non-destructive live verification tests. */
export const PUBLIC_TESTNET_REFERENCE_BADGES = {
  validActiveBadge: "JyP9WMomMnpViYS5wqbw4", // token_id=1667 on <12802, 0> (badge_valid=true)
  invalidHashMismatchBadge: "JyP9TuVfyJhJganGq2W8d", // token_id=1 on <12802, 0> (card 404 / hash mismatch, badge_valid=false)
} as const;
