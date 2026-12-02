/**
 * Automated Test Suite — Sentinel Fleet x Concordium Trusted Agents (Testnet — Agent #1675)
 */

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { AccountabilityTrail } from "../src/auditTrail.js";
import {
  buildSentinelAgentCard,
  computeCis2TokenAddress,
  extractConcordiumBadgeExtension,
} from "../src/agentCard.js";
import {
  buildCis8CanonicalBytes,
  decodeConcordiumAccountBytes,
  recoverUncompressedPubKeyFromPersonalSign,
  verifyCis8ProofAndBuildEnvelope,
} from "../src/cis8Linker.js";
import {
  type AgentRegistryMcpBuildRegisterResult,
  type BadgeVerificationReport,
  type ConcordiumTestnetChainSnapshot,
  type ConcordiumVerifierAdapter,
  deriveEvmAddressFromSecp256k1Hex,
  LiveConcordiumTestnetVerifier,
  type OnChainAgentAndCis8Report,
} from "../src/concordiumVerifier.js";
import {
  CONCORDIUM_BADGE_EXTENSION_URI,
  CONCORDIUM_TESTNET,
  SENTINEL_IDENTITY,
} from "../src/constants.js";
import { TrustedX402Gate, type X402ChallengePayload } from "../src/x402TrustedGate.js";

class MockConcordiumVerifier implements ConcordiumVerifierAdapter {
  private readonly reports: Record<string, BadgeVerificationReport>;

  constructor(reports: Record<string, BadgeVerificationReport>) {
    this.reports = reports;
  }

  public async inspectTestnetChain(
    ownerAccount = SENTINEL_IDENTITY.concordiumTestnetAccount
  ): Promise<ConcordiumTestnetChainSnapshot> {
    return {
      network: "testnet",
      grpcEndpoint: "grpc.testnet.concordium.com:20000",
      genesisHashHex: CONCORDIUM_TESTNET.genesisHashHex,
      genesisMatchesExpected: true,
      finalizedBlockHashHex: "11".repeat(32),
      finalizedBlockHeight: "51597057",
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
        derivedEvmAddress: SENTINEL_IDENTITY.baseOperationalAddress,
        registryStatus: "Active",
        registryOwner: SENTINEL_IDENTITY.concordiumTestnetAccount,
        proofScheme: "ethereum-personal-sign",
        ownerMatchesAgent: true,
      },
    };
  }

  public async verifyConcordiumBadge(
    badgeTokenOrAccount: string
  ): Promise<BadgeVerificationReport> {
    const found = this.reports[badgeTokenOrAccount];
    if (!found) {
      throw new Error(`Unexpected badge lookup: ${badgeTokenOrAccount}`);
    }
    return found;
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
      parameter_hex: "01",
      parameter_json: {},
      suggested_energy: 30000,
      sender: params.sender,
    };
  }
}

function makeMockFetch(challenge: X402ChallengePayload): {
  fetchMock: typeof fetch;
  capturedHeaders: Array<Record<string, string>>;
} {
  const capturedHeaders: Array<Record<string, string>> = [];
  const challengeB64 = Buffer.from(JSON.stringify(challenge), "utf8").toString("base64");

  const fetchMock: typeof fetch = async (_input, init) => {
    const rawHeaders = new Headers(init?.headers);
    const headerRecord: Record<string, string> = {};
    rawHeaders.forEach((v, k) => {
      headerRecord[k.toLowerCase()] = v;
    });
    capturedHeaders.push(headerRecord);

    if (!headerRecord["payment-signature"]) {
      return new Response(JSON.stringify(challenge), {
        status: 402,
        headers: {
          "content-type": "application/json",
          "payment-required": challengeB64,
        },
      });
    }

    const settlementB64 = Buffer.from(
      JSON.stringify({
        success: true,
        network: SENTINEL_IDENTITY.baseTestnetCaip2,
        transaction: "0x" + "ef".repeat(32),
      }),
      "utf8"
    ).toString("base64");

    return new Response(JSON.stringify({ status: "INVARIANT_INTACT", drift_bps: 0 }), {
      status: 200,
      headers: {
        "content-type": "application/json",
        "payment-response": settlementB64,
      },
    });
  };

  return { fetchMock, capturedHeaders };
}

describe("CIS-8004 / ERC-8004 Agent Card & Real Agent #1675 Encoding", () => {
  it("computes byte-exact Concordium Testnet CIS-2 token addresses including Sentinel Agent #1675", () => {
    expect(computeCis2TokenAddress(12802, 0, 0)).toBe("JyP9TtQC3HCNrTYR3sc2T");
    expect(computeCis2TokenAddress(12802, 0, 1)).toBe("JyP9TuVfyJhJganGq2W8d");
    expect(computeCis2TokenAddress(12802, 0, 42)).toBe("JyP9UgNRAN9MhhXHfGpp3");
    expect(computeCis2TokenAddress(12802, 0, 1675)).toBe("JyP9WWZcozovMYLJWWexS");
  });

  it("derives 0x5236AB695CFF69D48b4B4bD5d838E8450BE11525 from Agent #1675 on-chain secp256k1 pubkey", () => {
    const derived = deriveEvmAddressFromSecp256k1Hex(
      SENTINEL_IDENTITY.onChainUncompressedPubKeyHex
    );
    expect(derived?.toLowerCase()).toBe(SENTINEL_IDENTITY.baseOperationalAddress.toLowerCase());
  });

  it("builds Sentinel Fleet Agent Card defaulting to official Agent #1675 (JyP9WWZcozovMYLJWWexS)", () => {
    const bundle = buildSentinelAgentCard();
    expect(bundle.metadataHashHex).toMatch(/^[0-9a-f]{64}$/);
    expect(bundle.ownerDid).toBe(
      "did:ccd:testnet:acc:3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ"
    );

    const ext = extractConcordiumBadgeExtension(bundle.card as unknown as Record<string, unknown>);
    expect(ext).not.toBeNull();
    expect(ext?.uri).toBe(CONCORDIUM_BADGE_EXTENSION_URI);
    expect(ext?.params.tokenAddress).toBe(
      "ccd:4221332d34e1694168c2a0c0b3fd0f27/cis-2:JyP9WWZcozovMYLJWWexS"
    );
    expect(ext?.params.owner.account).toBe(
      "ccd:4221332d34e1694168c2a0c0b3fd0f27:3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ"
    );
    expect(ext?.params.externalReference.identifier).toBe(
      "0x5236AB695CFF69D48b4B4bD5d838E8450BE11525"
    );
    expect(ext?.params.externalReference.publicKey).toBe(
      SENTINEL_IDENTITY.onChainUncompressedPubKeyHex
    );
    expect(bundle.card.registrations[0]).toEqual({
      agentId: 1675,
      agentRegistry: "ccd:4221332d34e1694168c2a0c0b3fd0f27:12802.0",
      externalWallet: "eip155:8453:0x5236AB695CFF69D48b4B4bD5d838E8450BE11525",
    });
  });
});

describe("CIS-8 External Key Linker (Concordium <-> EVM Binding)", () => {
  it("produces the exact 249-byte CIS-8/v1/canonical vector matching Concordium Agent Registry MCP", () => {
    const accBytes = decodeConcordiumAccountBytes(
      "3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ"
    );
    expect(Buffer.from(accBytes).toString("hex")).toBe(
      "473587d4734c1809bf7ab8aa5cd3d4926834dffafa641e610099f7ec3b045aa4"
    );

    const canonical = buildCis8CanonicalBytes({
      concordiumAccount: "3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ",
      externalNamespace: "eip155:8453",
      externalPublicKeyHex: "04" + "11".repeat(64),
      proofScheme: "ethereum-personal-sign",
    });

    const expectedVectorHex =
      "4349532d382f76312f63616e6f6e6963616c" +
      "473587d4734c1809bf7ab8aa5cd3d4926834dffafa641e610099f7ec3b045aa4" +
      "01320000000000000000000000000000" +
      "4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796" +
      "0b0000006569703135353a38343533" +
      "0b0000006569703135353a38343533" +
      "16000000736563703235366b312d756e636f6d70726573736564" +
      "4100000004" +
      "11".repeat(64) +
      "16000000657468657265756d2d706572736f6e616c2d7369676e";

    expect(canonical.byteLength).toBe(249);
    expect(canonical.bytesHex).toBe(expectedVectorHex);
  });

  it("recovers uncompressed secp256k1 key from personal_sign and verifies CIS-8 ownership proof", async () => {
    const ephemeralPriv = generatePrivateKey();
    const account = privateKeyToAccount(ephemeralPriv);

    const discoverySig = await account.signMessage({ message: "discover-pubkey" });
    const { uncompressedPublicKeyHex, recoveredAddress } =
      await recoverUncompressedPubKeyFromPersonalSign(
        "discover-pubkey",
        discoverySig,
        account.address
      );

    expect(recoveredAddress.toLowerCase()).toBe(account.address.toLowerCase());
    expect(uncompressedPublicKeyHex).toMatch(/^04[0-9a-f]{128}$/);

    const canonical = buildCis8CanonicalBytes({
      concordiumAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
      externalPublicKeyHex: uncompressedPublicKeyHex,
    });
    const proofSig = await account.signMessage({ message: { raw: canonical.bytes } });

    const verified = await verifyCis8ProofAndBuildEnvelope({
      canonical,
      signatureHex: proofSig,
      expectedEvmAddress: account.address,
    });

    expect(verified.verifiedAddress.toLowerCase()).toBe(account.address.toLowerCase());
    expect(verified.cis8RegisterEnvelope.receive_name).toBe("CIS-8.registerExternalKey");
    expect(verified.cis8004ExternalRef.kind).toBe("Cis8");
    expect(verified.cis8004ExternalRef.contract_address).toEqual({ index: 12801, subindex: 0 });
  });
});

describe("Verified-by-Concordium x402 Testnet Gate & Accountability Trail", () => {
  const validChallenge: X402ChallengePayload = {
    x402Version: 2,
    accepts: [
      {
        scheme: "exact",
        network: SENTINEL_IDENTITY.baseTestnetCaip2,
        asset: SENTINEL_IDENTITY.baseSepoliaUsdcAsset,
        amount: "50000",
        payTo: SENTINEL_IDENTITY.baseOperationalAddress,
        maxTimeoutSeconds: 120,
      },
    ],
  };

  it("blocks tampered / revoked / wallet-mismatched badges and authorizes Sentinel Agent #1675", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "sentinel-ccd-test-"));
    try {
      const auditFile = join(tempDir, "trail.jsonl");
      const trail = new AccountabilityTrail(auditFile);

      const verifier = new MockConcordiumVerifier({
        revokedBadge: {
          badgeIdOrAccount: "revokedBadge",
          tokenAddress: "revokedBadge",
          tokenId: 10,
          ownerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
          statusActive: false,
          hasOnChainAgentUri: true,
          onChainMetadataHashHex: "aa".repeat(32),
          cardSha256Hex: "aa".repeat(32),
          hashMatchesOnChain: true,
          badgeWellFormed: true,
          badgeValid: false,
          onChainCis8Verified: false,
          externalReference: {
            namespace: "eip155:84532",
            identifier: SENTINEL_IDENTITY.baseOperationalAddress,
          },
          issues: [],
        },
        tamperedBadge: {
          badgeIdOrAccount: "tamperedBadge",
          tokenAddress: "tamperedBadge",
          tokenId: 11,
          ownerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
          statusActive: true,
          hasOnChainAgentUri: true,
          onChainMetadataHashHex: "aa".repeat(32),
          cardSha256Hex: "bb".repeat(32),
          hashMatchesOnChain: false,
          badgeWellFormed: true,
          badgeValid: false,
          onChainCis8Verified: false,
          externalReference: {
            namespace: "eip155:84532",
            identifier: SENTINEL_IDENTITY.baseOperationalAddress,
          },
          issues: [],
        },
        wrongWalletBadge: {
          badgeIdOrAccount: "wrongWalletBadge",
          tokenAddress: "wrongWalletBadge",
          tokenId: 12,
          ownerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
          statusActive: true,
          hasOnChainAgentUri: true,
          onChainMetadataHashHex: "cc".repeat(32),
          cardSha256Hex: "cc".repeat(32),
          hashMatchesOnChain: true,
          badgeWellFormed: true,
          badgeValid: true,
          onChainCis8Verified: false,
          externalReference: {
            namespace: "eip155:84532",
            identifier: "0x1111111111111111111111111111111111111111",
          },
          issues: [],
        },
        JyP9WWZcozovMYLJWWexS: {
          badgeIdOrAccount: "JyP9WWZcozovMYLJWWexS",
          tokenAddress: "JyP9WWZcozovMYLJWWexS",
          tokenId: 1675,
          ownerAccount: SENTINEL_IDENTITY.concordiumTestnetAccount,
          statusActive: true,
          hasOnChainAgentUri: false,
          onChainMetadataHashHex:
            "8ae4861e5313d83ba09b977d96d4a59d760bbc8507ae9207b1044ccb8be291cd",
          cardSha256Hex: null,
          hashMatchesOnChain: false,
          badgeWellFormed: true,
          badgeValid: false,
          onChainCis8Verified: true,
          externalReference: {
            namespace: "eip155:8453",
            identifier: SENTINEL_IDENTITY.baseOperationalAddress,
          },
          issues: [],
        },
      });

      const { fetchMock, capturedHeaders } = makeMockFetch(validChallenge);
      const gate = new TrustedX402Gate({ verifier, auditTrail: trail, fetchImpl: fetchMock });

      let signerCalls = 0;
      const signer = async (): Promise<string> => {
        signerCalls += 1;
        return Buffer.from(JSON.stringify({ x402Version: 2, signed: true })).toString("base64");
      };

      const r1 = await gate.executeVerifiedTestnetCall({
        targetUrl: "https://testnet.example/api/scan",
        requestBody: {},
        counterpartyBadgeTokenAddress: "revokedBadge",
        payerTestnetSigner: signer,
      });
      expect(r1.authorized).toBe(false);
      expect(r1.decision).toBe("BLOCKED_INACTIVE_OR_REVOKED");

      const r2 = await gate.executeVerifiedTestnetCall({
        targetUrl: "https://testnet.example/api/scan",
        requestBody: {},
        counterpartyBadgeTokenAddress: "tamperedBadge",
        payerTestnetSigner: signer,
      });
      expect(r2.authorized).toBe(false);
      expect(r2.decision).toBe("BLOCKED_HASH_MISMATCH");

      const r3 = await gate.executeVerifiedTestnetCall({
        targetUrl: "https://testnet.example/api/scan",
        requestBody: {},
        counterpartyBadgeTokenAddress: "wrongWalletBadge",
        requireCis8WalletMatch: true,
        payerTestnetSigner: signer,
      });
      expect(r3.authorized).toBe(false);
      expect(r3.decision).toBe("BLOCKED_CIS8_WALLET_MISMATCH");

      expect(signerCalls).toBe(0);

      // Sentinel Official Agent #1675 (`JyP9WWZcozovMYLJWWexS`) -> authorizes & settles
      const r4 = await gate.executeVerifiedTestnetCall({
        targetUrl: "https://testnet.example/api/scan",
        requestBody: {},
        counterpartyBadgeTokenAddress: "JyP9WWZcozovMYLJWWexS",
        requireCis8WalletMatch: true,
        payerTestnetSigner: signer,
      });
      expect(r4.authorized).toBe(true);
      expect(r4.decision).toBe("AUTHORIZED_X402_TESTNET");
      expect(r4.httpStatus).toBe(200);
      expect(signerCalls).toBe(1);
      expect(capturedHeaders[capturedHeaders.length - 1]?.["payment-signature"]).toBeDefined();

      const checkOk = trail.verifyIntegrity();
      expect(checkOk.valid).toBe(true);
      expect(checkOk.entriesChecked).toBe(4);

      const entries = trail.readAll();
      if (entries[1]) {
        entries[1].reason = "tampered reason";
      }
      writeFileSync(
        auditFile,
        entries.map((e) => JSON.stringify(e)).join("\n") + "\n",
        "utf8"
      );
      const checkTampered = trail.verifyIntegrity();
      expect(checkTampered.valid).toBe(false);
      expect(checkTampered.brokenAtSequence).toBe(2);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("enforces hard Testnet boundary by rejecting Mainnet x402 challenges", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "sentinel-ccd-net-"));
    try {
      const trail = new AccountabilityTrail(join(tempDir, "trail.jsonl"));
      const mainnetChallenge: X402ChallengePayload = {
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            amount: "50000",
            payTo: SENTINEL_IDENTITY.baseOperationalAddress,
            maxTimeoutSeconds: 60,
          },
        ],
      };
      const { fetchMock } = makeMockFetch(mainnetChallenge);
      const verifier = new MockConcordiumVerifier({});
      const gate = new TrustedX402Gate({ verifier, auditTrail: trail, fetchImpl: fetchMock });

      await expect(
        gate.executeVerifiedTestnetCall({
          targetUrl: "https://mainnet.example/api/scan",
          requestBody: {},
          counterpartyBadgeTokenAddress: "anyBadge",
          payerTestnetSigner: async () => "unused",
        })
      ).rejects.toThrow(/Testnet safety boundary/);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("LiveConcordiumTestnetVerifier MCP Parser & Negative Security Guards", () => {
  it("parses Agent Registry MCP check_badge + CIS-8 responses and surfaces MCP tool errors", async () => {
    const fakeMcpFetch: typeof fetch = async (_input, init) => {
      const req = JSON.parse(String(init?.body ?? "{}")) as {
        params?: { name?: string; arguments?: { id?: string } };
      };
      const toolName = req.params?.name;

      if (toolName === "check_badge" && req.params?.arguments?.id === "badId") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: {
              isError: true,
              content: [{ type: "text", text: "config error: invalid badge token" }],
            },
          }),
          { status: 200 }
        );
      }

      if (toolName === "agent_by_token_address") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            result: {
              isError: false,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    token_address: "JyP9WWZcozovMYLJWWexS",
                    token_id_u64: 1675,
                    owner_account: SENTINEL_IDENTITY.concordiumTestnetAccount,
                    status: "Active",
                    metadata_hash_hex: "8a".repeat(32),
                    external_reference: {
                      contract_address: { index: 12801, subindex: 0 },
                      kind: "Cis8",
                      key: {
                        namespace: "eip155:8453",
                        key_type: "secp256k1-uncompressed",
                        public_key_hex: SENTINEL_IDENTITY.onChainUncompressedPubKeyHex,
                      },
                    },
                  }),
                },
              ],
            },
          }),
          { status: 200 }
        );
      }

      if (toolName === "owner_of_key") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 3,
            result: {
              isError: false,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    owner: SENTINEL_IDENTITY.concordiumTestnetAccount,
                    status: "Active",
                    proof_scheme: "ethereum-personal-sign",
                  }),
                },
              ],
            },
          }),
          { status: 200 }
        );
      }

      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            isError: false,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  token_id: 1675,
                  token_address: "JyP9WWZcozovMYLJWWexS",
                  card_sha256: null,
                  badge_valid: false,
                  on_chain: {
                    owner_account: SENTINEL_IDENTITY.concordiumTestnetAccount,
                    metadata_hash_hex: "8a".repeat(32),
                  },
                  checks: {
                    status_active: true,
                    has_agent_uri: false,
                    hash_matches_on_chain: false,
                    badge_well_formed: false,
                  },
                  issues: [],
                }),
              },
            ],
          },
        }),
        { status: 200 }
      );
    };

    const verifier = new LiveConcordiumTestnetVerifier({ fetchImpl: fakeMcpFetch });
    const parsed = await verifier.verifyConcordiumBadge("JyP9WWZcozovMYLJWWexS");
    expect(parsed.tokenId).toBe(1675);
    expect(parsed.onChainCis8Verified).toBe(true);
    expect(parsed.externalReference.identifier?.toLowerCase()).toBe(
      SENTINEL_IDENTITY.baseOperationalAddress.toLowerCase()
    );

    await expect(verifier.verifyConcordiumBadge("badId")).rejects.toThrow(
      /MCP tool error \(check_badge\)/
    );
  });

  it("rejects corrupted Base58Check Concordium addresses and wrong-wallet EIP-191 signatures", async () => {
    expect(() =>
      decodeConcordiumAccountBytes("3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLa")
    ).toThrow(/checksum/);

    const signerAccount = privateKeyToAccount(generatePrivateKey());
    const otherAccount = privateKeyToAccount(generatePrivateKey());
    const sig = await signerAccount.signMessage({ message: "probe" });

    await expect(
      recoverUncompressedPubKeyFromPersonalSign("probe", sig, otherAccount.address)
    ).rejects.toThrow(/does not match expected/);
  });
});
