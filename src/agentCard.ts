/**
 * CIS-8004 + ERC-8004 Dual-Compatible Agent Card Builder & Validator for Sentinel Fleet.
 *
 * Conforms strictly to Concordium's `concordium-badge/v1` A2A extension specification:
 * - Extension URI: https://docs.concordium.com/a2a-extensions/concordium-badge/v1
 * - Testnet contracts: CIS-8004 <12802, 0> and CIS-8 <12801, 0>
 * - CIS-8 externalReference linking Concordium Testnet account
 *   `3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ` <-> Base operational key
 *   `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525`
 * - ERC-8004 `registrations` compatibility array + W3C `did:ccd` decentralized identifier
 */

import { createHash } from "node:crypto";
import {
  CONCORDIUM_BADGE_EXTENSION_URI,
  CONCORDIUM_TESTNET,
  SENTINEL_IDENTITY,
} from "./constants.js";

export interface AgentSkill {
  id: string;
  name: string;
  description: string;
  tags: string[];
}

export interface ConcordiumExternalReference {
  kind: "Cis8";
  namespace: string;
  identifier: string;
  keyType: "secp256k1-uncompressed";
  publicKey: string;
  contractAddress: string;
}

export interface ConcordiumBadgeParams {
  tokenAddress: string | null;
  owner: {
    account: string;
    did: string;
  };
  agentWallet: string;
  contracts: {
    cis8004: string;
    cis8: string;
  };
  externalReference: ConcordiumExternalReference;
  services: Record<string, string>;
  verify: string;
  verification: {
    service: string;
    verifyUrl: string;
    mcp: string;
    docs: string;
  };
}

export interface ConcordiumBadgeExtension {
  uri: typeof CONCORDIUM_BADGE_EXTENSION_URI;
  description: string;
  required: boolean;
  params: ConcordiumBadgeParams;
}

export interface Erc8004RegistrationEntry {
  agentId: number | null;
  agentRegistry: string;
  externalWallet?: string;
}

export interface SentinelAgentCard {
  schemaVersion: "1.0";
  name: string;
  description: string;
  url: string;
  version: string;
  provider: {
    organization: string;
    url: string;
  };
  documentationUrl: string;
  defaultInputModes: string[];
  defaultOutputModes: string[];
  authentication: {
    schemes: string[];
  };
  skills: AgentSkill[];
  capabilities: {
    streaming: boolean;
    pushNotifications: boolean;
    extensions: ConcordiumBadgeExtension[];
  };
  registrations: Erc8004RegistrationEntry[];
}

export interface BuildAgentCardOptions {
  ownerAccount?: string;
  externalAddress?: string;
  externalNamespace?: string;
  agentUri?: string;
  tokenId?: number | null;
  badgeTokenAddress?: string | null;
  version?: string;
}

export interface BuiltAgentCardBundle {
  card: SentinelAgentCard;
  cardJson: string;
  metadataHashHex: string;
  ownerDid: string;
  badgeExtension: ConcordiumBadgeExtension;
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function base58Encode(bytes: Uint8Array): string {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }

  const digits: number[] = [0];
  for (let i = leadingZeros; i < bytes.length; i += 1) {
    let carry = bytes[i] ?? 0;
    for (let j = 0; j < digits.length; j += 1) {
      carry += (digits[j] ?? 0) << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let out = "1".repeat(leadingZeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    out += BASE58_ALPHABET[digits[i] ?? 0];
  }
  return out;
}

export function base58Decode(value: string): Uint8Array {
  if (!value || value.trim() !== value) {
    throw new Error("Invalid Base58 string: empty or contains whitespace.");
  }
  let leadingOnes = 0;
  while (leadingOnes < value.length && value[leadingOnes] === "1") {
    leadingOnes += 1;
  }

  const bytes: number[] = [];
  for (let i = leadingOnes; i < value.length; i += 1) {
    const ch = value[i] ?? "";
    const charIndex = BASE58_ALPHABET.indexOf(ch);
    if (charIndex < 0) {
      throw new Error(`Invalid Base58 character '${ch}'.`);
    }
    let carry = charIndex;
    for (let j = 0; j < bytes.length; j += 1) {
      carry += (bytes[j] ?? 0) * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  const result = new Uint8Array(leadingOnes + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    result[leadingOnes + i] = bytes[bytes.length - 1 - i] ?? 0;
  }
  return result;
}

function encodeUnsignedLeb128(val: bigint): Uint8Array {
  if (val < 0n) {
    throw new Error("LEB128 requires non-negative bigint.");
  }
  const out: number[] = [];
  let remaining = val;
  do {
    let byte = Number(remaining & 0x7fn);
    remaining >>= 7n;
    if (remaining !== 0n) {
      byte |= 0x80;
    }
    out.push(byte);
  } while (remaining !== 0n);
  return Uint8Array.from(out);
}

/**
 * Pure off-chain computation of Concordium CIS-2 Base58Check token address
 * (matches `token_address` on `https://agent-registry-mcp.concordium.com/mcp`).
 * Layout: version byte (2) + LEB128(index) + LEB128(subindex) + token_id (8-byte u64 BE) + 4-byte double-SHA256 checksum.
 */
export function computeCis2TokenAddress(
  contractIndex: number,
  contractSubindex: number,
  tokenId: number | bigint
): string {
  const indexBytes = encodeUnsignedLeb128(BigInt(contractIndex));
  const subindexBytes = encodeUnsignedLeb128(BigInt(contractSubindex));
  const tokenBytes = new Uint8Array(8);
  const view = new DataView(tokenBytes.buffer);
  view.setBigUint64(0, BigInt(tokenId), true); // little-endian 8-byte CIS-8004 u64 token id

  const payload = new Uint8Array(1 + indexBytes.length + subindexBytes.length + tokenBytes.length);
  payload[0] = 2; // Concordium Base58Check version 2 for CIS-2 token addresses
  payload.set(indexBytes, 1);
  payload.set(subindexBytes, 1 + indexBytes.length);
  payload.set(tokenBytes, 1 + indexBytes.length + subindexBytes.length);

  const firstHash = createHash("sha256").update(payload).digest();
  const secondHash = createHash("sha256").update(firstHash).digest();
  const checked = new Uint8Array(payload.length + 4);
  checked.set(payload, 0);
  checked.set(secondHash.subarray(0, 4), payload.length);

  return base58Encode(checked);
}

export const SENTINEL_DEFAULT_SKILLS: AgentSkill[] = [
  {
    id: "invariant_shield_scan",
    name: "AMM Conservation-Law Invariant Shield",
    description:
      "Deterministic Decimal(78) constant-product (x*y=k) reserve drift and manipulation check.",
    tags: ["defi", "invariant", "amm", "x402", "concordium-verified"],
  },
  {
    id: "oracle_divergence_circuit_breaker",
    name: "Oracle vs. DEX Spot Divergence Circuit Breaker",
    description:
      "Evaluates basis-point divergence (default 300 bps) between spot reserves and reference feeds.",
    tags: ["defi", "oracle", "circuit-breaker", "x402"],
  },
  {
    id: "erc4626_vault_solvency",
    name: "ERC-4626 Share-Inflation & Solvency Audit",
    description:
      "Audits totalAssets(), totalSupply(), and convertToAssets() for donation/inflation attacks.",
    tags: ["defi", "erc4626", "solvency", "x402"],
  },
  {
    id: "tx_preflight_simulation",
    name: "Non-Broadcasting Multi-Chain Preflight Simulator",
    description:
      "Read-only transaction simulation decoding revert reasons and authority mutations without signing.",
    tags: ["simulation", "preflight", "security", "x402"],
  },
];

export function buildSentinelAgentCard(options: BuildAgentCardOptions = {}): BuiltAgentCardBundle {
  const ownerAccount = options.ownerAccount ?? SENTINEL_IDENTITY.concordiumTestnetAccount;
  const externalAddress = options.externalAddress ?? SENTINEL_IDENTITY.baseOperationalAddress;
  const externalNamespace = options.externalNamespace ?? SENTINEL_IDENTITY.baseMainnetCaip2;
  const agentUri = options.agentUri ?? SENTINEL_IDENTITY.agentCardUri;
  const version = options.version ?? "2.3.0";
  const tokenId =
    options.tokenId === undefined ? SENTINEL_IDENTITY.agentTokenId : options.tokenId;

  const chainPrefix = CONCORDIUM_TESTNET.caip2ChainId;
  const cis8004Ref = `${chainPrefix}:${CONCORDIUM_TESTNET.contracts.cis8004AgentRegistry.index}.${CONCORDIUM_TESTNET.contracts.cis8004AgentRegistry.subindex}`;
  const cis8Ref = `${chainPrefix}:${CONCORDIUM_TESTNET.contracts.cis8ExternalKeyRegistry.index}.${CONCORDIUM_TESTNET.contracts.cis8ExternalKeyRegistry.subindex}`;
  const ownerDid = `did:ccd:testnet:acc:${ownerAccount}`;

  const resolvedBadgeBase58 =
    options.badgeTokenAddress !== undefined
      ? options.badgeTokenAddress
      : tokenId !== null
        ? computeCis2TokenAddress(
            CONCORDIUM_TESTNET.contracts.cis8004AgentRegistry.index,
            CONCORDIUM_TESTNET.contracts.cis8004AgentRegistry.subindex,
            tokenId
          )
        : null;

  const caipTokenAddress = resolvedBadgeBase58
    ? `${chainPrefix}/cis-2:${resolvedBadgeBase58}`
    : null;

  const verifyTarget = resolvedBadgeBase58 ?? ownerAccount;

  const badgeExtension: ConcordiumBadgeExtension = {
    uri: CONCORDIUM_BADGE_EXTENSION_URI,
    description: "Verified by Concordium badge — on-chain agent identity in a CIS-8004 registry",
    required: false,
    params: {
      tokenAddress: caipTokenAddress,
      owner: {
        account: `${chainPrefix}:${ownerAccount}`,
        did: ownerDid,
      },
      agentWallet: `${chainPrefix}:${ownerAccount}`,
      contracts: {
        cis8004: cis8004Ref,
        cis8: cis8Ref,
      },
      externalReference: {
        kind: "Cis8",
        namespace: externalNamespace,
        identifier: externalAddress,
        keyType: "secp256k1-uncompressed",
        publicKey: SENTINEL_IDENTITY.onChainUncompressedPubKeyHex,
        contractAddress: cis8Ref,
      },
      services: {
        x402TestnetNamespace: SENTINEL_IDENTITY.baseTestnetCaip2,
        x402RecipientEvm: externalAddress,
        mcpDiscovery: "https://api.sentinelfleet.tech/llms.txt",
      },
      verify:
        "Resolve tokenAddress via CIS-8004 agent_of; confirm owner + status=Active + card SHA-256 == metadata_hash.",
      verification: {
        service: "Concordium Agent Registry",
        verifyUrl: `${CONCORDIUM_TESTNET.badgeCheckRestBaseUrl}/${verifyTarget}`,
        mcp: CONCORDIUM_TESTNET.agentRegistryMcpUrl,
        docs: "https://docs.concordium.com/en/mainnet/technical-reference/agent-registry/concordium-badge.html",
      },
    },
  };

  const card: SentinelAgentCard = {
    schemaVersion: "1.0",
    name: "Sentinel Fleet — Multi-Chain DeFi Invariant & Risk Guard",
    description:
      "Deterministic read-only DeFi conservation-law invariant shields, oracle divergence circuit breakers, ERC-4626 solvency audits, and non-broadcasting preflight simulation anchored to Concordium ZKP accountability (CIS-8004 + CIS-8).",
    url: agentUri,
    version,
    provider: {
      organization: SENTINEL_IDENTITY.organizationName,
      url: SENTINEL_IDENTITY.websiteUrl,
    },
    documentationUrl: SENTINEL_IDENTITY.documentationUrl,
    defaultInputModes: ["application/json", "text/markdown"],
    defaultOutputModes: ["application/json", "text/markdown"],
    authentication: {
      schemes: ["x402"],
    },
    skills: SENTINEL_DEFAULT_SKILLS,
    capabilities: {
      streaming: false,
      pushNotifications: false,
      extensions: [badgeExtension],
    },
    registrations: [
      {
        agentId: tokenId,
        agentRegistry: cis8004Ref,
        externalWallet: `${externalNamespace}:${externalAddress}`,
      },
    ],
  };

  const cardJson = `${JSON.stringify(card, null, 2)}\n`;
  const metadataHashHex = createHash("sha256").update(Buffer.from(cardJson, "utf8")).digest("hex");

  return {
    card,
    cardJson,
    metadataHashHex,
    ownerDid,
    badgeExtension,
  };
}

export function extractConcordiumBadgeExtension(
  card: Record<string, unknown>
): ConcordiumBadgeExtension | null {
  const capabilities = card.capabilities as { extensions?: unknown[] } | undefined;
  if (!capabilities || !Array.isArray(capabilities.extensions)) {
    return null;
  }
  const found = capabilities.extensions.find((ext) => {
    if (!ext || typeof ext !== "object") {
      return false;
    }
    return (ext as { uri?: string }).uri === CONCORDIUM_BADGE_EXTENSION_URI;
  });
  return (found as ConcordiumBadgeExtension | undefined) ?? null;
}
