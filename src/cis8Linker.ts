/**
 * CIS-8 External Key Linker (Concordium Testnet <12801, 0>).
 *
 * Implements the exact byte-for-byte `CIS-8/v1/canonical` binary message specification
 * verified against `https://agent-registry-mcp.concordium.com/mcp` (`build_cis8_canonical_bytes`),
 * recovers uncompressed 65-byte secp256k1 public keys from EIP-191 `personal_sign` signatures,
 * and constructs sign-ready `CIS-8.registerExternalKey` & `CIS-8004.setExternalReference` payloads
 * binding `3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ` <-> `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525`.
 */

import { createHash } from "node:crypto";
import { hashMessage, recoverAddress, recoverPublicKey, type Hex } from "viem";
import { base58Decode } from "./agentCard.js";
import { CONCORDIUM_TESTNET, SENTINEL_IDENTITY } from "./constants.js";

export interface Cis8CanonicalBytesInput {
  concordiumAccount?: string;
  contractIndex?: number;
  contractSubindex?: number;
  genesisHashHex?: string;
  externalNamespace?: string;
  externalKeyNamespace?: string;
  externalKeyType?: "secp256k1-uncompressed";
  externalPublicKeyHex: string; // 65-byte uncompressed hex (130 hex chars starting with 04, without 0x)
  proofScheme?: "ethereum-personal-sign";
}

export interface Cis8CanonicalBytesResult {
  bytes: Uint8Array;
  bytesHex: string;
  byteLength: number;
  prefixUtf8: "CIS-8/v1/canonical";
  concordiumAccount: string;
  contractAddress: { index: number; subindex: number };
  genesisHashHex: string;
  externalNamespace: string;
  externalKeyType: string;
  externalPublicKeyHex: string;
  proofScheme: string;
}

export interface Cis8ExternalKeyObject {
  namespace: string;
  key_type: string;
  public_key_hex: string;
}

export interface Cis8RegisterTxEnvelope {
  network: "testnet";
  contract_address: { index: number; subindex: number };
  receive_name: "CIS-8.registerExternalKey";
  sender: string;
  external_key: Cis8ExternalKeyObject;
  proof: {
    scheme: "ethereum-personal-sign";
    signature_hex: string;
  };
  metadata: Array<{ key: string; value: string }>;
}

export interface Cis8004ExternalReferenceParam {
  contract_address: { index: number; subindex: number };
  kind: "Cis8";
  key: Cis8ExternalKeyObject;
}

function strip0x(hexValue: string): string {
  return hexValue.startsWith("0x") || hexValue.startsWith("0X") ? hexValue.slice(2) : hexValue;
}

function hexToBytes(hexValue: string, fieldName: string): Uint8Array {
  const clean = strip0x(hexValue).trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(`${fieldName} must be valid even-length hex.`);
  }
  return Uint8Array.from(Buffer.from(clean, "hex"));
}

function encodeLengthPrefixedBytes(raw: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + raw.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, raw.length, true); // u32 little-endian length prefix
  out.set(raw, 4);
  return out;
}

function encodeLengthPrefixedUtf8(text: string): Uint8Array {
  return encodeLengthPrefixedBytes(Uint8Array.from(Buffer.from(text, "utf8")));
}

/**
 * Decodes a Base58Check Concordium AccountAddress (e.g. `3V77ov...`) into its raw 32-byte payload,
 * verifying version byte `1` and the 4-byte double-SHA-256 checksum.
 */
export function decodeConcordiumAccountBytes(accountAddress: string): Uint8Array {
  const decoded = base58Decode(accountAddress);
  if (decoded.length !== 37) {
    throw new Error(
      `Invalid Concordium AccountAddress length (${decoded.length} bytes; expected 37).`
    );
  }
  if (decoded[0] !== 1) {
    throw new Error(`Invalid Concordium AccountAddress version byte (${decoded[0]}; expected 1).`);
  }
  const payload = decoded.subarray(0, 33);
  const checksum = decoded.subarray(33, 37);
  const h1 = createHash("sha256").update(payload).digest();
  const h2 = createHash("sha256").update(h1).digest();
  for (let i = 0; i < 4; i += 1) {
    if (checksum[i] !== h2[i]) {
      throw new Error("Invalid Concordium AccountAddress Base58Check checksum.");
    }
  }
  return decoded.subarray(1, 33);
}

/**
 * Builds the exact 249-byte `CIS-8/v1/canonical` binary message for Ethereum/Base secp256k1 keys.
 * Matches `build_cis8_canonical_bytes` on `https://agent-registry-mcp.concordium.com/mcp` byte-for-byte.
 */
export function buildCis8CanonicalBytes(input: Cis8CanonicalBytesInput): Cis8CanonicalBytesResult {
  const concordiumAccount =
    input.concordiumAccount ?? SENTINEL_IDENTITY.concordiumTestnetAccount;
  const contractIndex =
    input.contractIndex ?? CONCORDIUM_TESTNET.contracts.cis8ExternalKeyRegistry.index;
  const contractSubindex =
    input.contractSubindex ?? CONCORDIUM_TESTNET.contracts.cis8ExternalKeyRegistry.subindex;
  const genesisHashHex = (input.genesisHashHex ?? CONCORDIUM_TESTNET.genesisHashHex).toLowerCase();
  const externalNamespace = input.externalNamespace ?? SENTINEL_IDENTITY.baseMainnetCaip2;
  const externalKeyNamespace = input.externalKeyNamespace ?? externalNamespace;
  const externalKeyType = input.externalKeyType ?? "secp256k1-uncompressed";
  const proofScheme = input.proofScheme ?? "ethereum-personal-sign";

  const pubKeyClean = strip0x(input.externalPublicKeyHex).toLowerCase();
  if (pubKeyClean.length !== 130 || !pubKeyClean.startsWith("04")) {
    throw new Error(
      "externalPublicKeyHex must be an uncompressed 65-byte secp256k1 public key (130 hex chars starting with '04')."
    );
  }

  const prefixBytes = Uint8Array.from(Buffer.from("CIS-8/v1/canonical", "utf8")); // 18 bytes (no length prefix)
  const accountBytes = decodeConcordiumAccountBytes(concordiumAccount); // 32 bytes

  const contractAddrBytes = new Uint8Array(16);
  const contractView = new DataView(contractAddrBytes.buffer);
  contractView.setBigUint64(0, BigInt(contractIndex), true);
  contractView.setBigUint64(8, BigInt(contractSubindex), true);

  const genesisBytes = hexToBytes(genesisHashHex, "genesisHashHex");
  if (genesisBytes.length !== 32) {
    throw new Error("genesisHashHex must be 32 bytes (64 hex chars).");
  }

  const nsBytes = encodeLengthPrefixedUtf8(externalNamespace);
  const keyNsBytes = encodeLengthPrefixedUtf8(externalKeyNamespace);
  const keyTypeBytes = encodeLengthPrefixedUtf8(externalKeyType);
  const pubKeyFieldBytes = encodeLengthPrefixedBytes(hexToBytes(pubKeyClean, "externalPublicKeyHex"));
  const schemeBytes = encodeLengthPrefixedUtf8(proofScheme);

  const chunks = [
    prefixBytes,
    accountBytes,
    contractAddrBytes,
    genesisBytes,
    nsBytes,
    keyNsBytes,
    keyTypeBytes,
    pubKeyFieldBytes,
    schemeBytes,
  ];

  const totalLength = chunks.reduce((acc, c) => acc + c.length, 0);
  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.length;
  }

  return {
    bytes: combined,
    bytesHex: Buffer.from(combined).toString("hex"),
    byteLength: combined.length,
    prefixUtf8: "CIS-8/v1/canonical",
    concordiumAccount,
    contractAddress: { index: contractIndex, subindex: contractSubindex },
    genesisHashHex,
    externalNamespace,
    externalKeyType,
    externalPublicKeyHex: pubKeyClean,
    proofScheme,
  };
}

/**
 * Recovers an uncompressed 65-byte secp256k1 public key (`04...`) from ANY EIP-191 `personal_sign`
 * message + signature produced by the target EVM wallet (so private keys never leave MetaMask/Rabby).
 */
export async function recoverUncompressedPubKeyFromPersonalSign(
  messageBytesOrText: Uint8Array | string,
  signatureHex: string,
  expectedEvmAddress?: string
): Promise<{ uncompressedPublicKeyHex: string; recoveredAddress: string }> {
  const sig = (signatureHex.startsWith("0x") ? signatureHex : `0x${signatureHex}`) as Hex;
  const messageArg =
    typeof messageBytesOrText === "string" ? messageBytesOrText : { raw: messageBytesOrText };
  const digest = hashMessage(messageArg);
  const fullPubKey = await recoverPublicKey({ hash: digest, signature: sig });
  const recoveredAddr = await recoverAddress({ hash: digest, signature: sig });

  if (
    expectedEvmAddress &&
    recoveredAddr.toLowerCase() !== expectedEvmAddress.trim().toLowerCase()
  ) {
    throw new Error(
      `Recovered EVM address ${recoveredAddr} does not match expected ${expectedEvmAddress}.`
    );
  }

  return {
    uncompressedPublicKeyHex: strip0x(fullPubKey).toLowerCase(),
    recoveredAddress: recoveredAddr,
  };
}

/**
 * Verifies an EIP-191 `ethereum-personal-sign` ownership proof over `CIS-8/v1/canonical` bytes
 * and builds the sign-ready `CIS-8.registerExternalKey` & `CIS-8004.setExternalReference` envelopes.
 */
export async function verifyCis8ProofAndBuildEnvelope(params: {
  canonical: Cis8CanonicalBytesResult;
  signatureHex: string;
  expectedEvmAddress: string;
}): Promise<{
  verifiedAddress: string;
  cis8RegisterEnvelope: Cis8RegisterTxEnvelope;
  cis8004ExternalRef: Cis8004ExternalReferenceParam;
}> {
  const { uncompressedPublicKeyHex, recoveredAddress } =
    await recoverUncompressedPubKeyFromPersonalSign(
      params.canonical.bytes,
      params.signatureHex,
      params.expectedEvmAddress
    );

  if (uncompressedPublicKeyHex !== params.canonical.externalPublicKeyHex.toLowerCase()) {
    throw new Error(
      "Signature public key does not match the public key embedded in CIS-8 canonical bytes."
    );
  }

  const externalKeyObj: Cis8ExternalKeyObject = {
    namespace: params.canonical.externalNamespace,
    key_type: params.canonical.externalKeyType,
    public_key_hex: uncompressedPublicKeyHex,
  };

  const cis8RegisterEnvelope: Cis8RegisterTxEnvelope = {
    network: "testnet",
    contract_address: params.canonical.contractAddress,
    receive_name: "CIS-8.registerExternalKey",
    sender: params.canonical.concordiumAccount,
    external_key: externalKeyObj,
    proof: {
      scheme: "ethereum-personal-sign",
      signature_hex: strip0x(params.signatureHex).toLowerCase(),
    },
    metadata: [
      { key: "evm_address", value: recoveredAddress },
      { key: "agent", value: "Sentinel Fleet Trusted Agent" },
      { key: "badge_binding", value: "Verified by Concordium" },
    ],
  };

  const cis8004ExternalRef: Cis8004ExternalReferenceParam = {
    contract_address: params.canonical.contractAddress,
    kind: "Cis8",
    key: externalKeyObj,
  };

  return {
    verifiedAddress: recoveredAddress,
    cis8RegisterEnvelope,
    cis8004ExternalRef,
  };
}
