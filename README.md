# Sentinel Fleet — Concordium Trusted Agent (Testnet)

> **Concordium Trusted Agents Hackathon Submission** — Verifiable ZKP Accountability (`CIS-8004` + `ERC-8004`), Cross-Chain Key Binding (`CIS-8`), and `Verified by Concordium` Payment Gating for Autonomous `x402` DeFi Security Agents.

- **Network Scope:** 100% **Concordium Testnet** (`ccd:4221332d34e1694168c2a0c0b3fd0f27`) + **Base Sepolia Testnet** (`eip155:84532` for `x402` test payments).
- **Zero-Secret Policy:** Private keys, mnemonics, and wallet exports are **never** stored, accepted, or committed in this repository. All real account signatures happen strictly inside browser wallet extensions (**Concordium Wallet for Web** + **MetaMask / Rabby**).
- **Complete Production Isolation:** Standalone repository — never touches or modifies Sentinel Fleet production microservices.

---

## Verified Project Identifiers

| Layer | Identifier / Contract | Value |
| :--- | :--- | :--- |
| **Concordium Testnet Owner** | Base58 `AccountAddress` | `3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ` |
| **Owner W3C DID** | `did:ccd` (Testnet) | `did:ccd:testnet:acc:3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ` |
| **Sentinel Operational Wallet** | EVM / Base Address | `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525` |
| **CIS-8004 Agent Registry** | Concordium Testnet Contract | `<12802, 0>` (`ccd:4221332d34e1694168c2a0c0b3fd0f27:12802.0`) |
| **CIS-8 External Key Registry** | Concordium Testnet Contract | `<12801, 0>` (`ccd:4221332d34e1694168c2a0c0b3fd0f27:12801.0`) |
| **Concordium Testnet gRPC** | `@concordium/web-sdk/nodejs` | `grpc.testnet.concordium.com:20000` (TLS) |
| **Agent Registry MCP** | Official Concordium MCP | `https://agent-registry-mcp.concordium.com/mcp` |

---

## Architecture

```mermaid
flowchart LR
    subgraph ConcordiumTestnet["Concordium Testnet (ZKP Identity Layer)"]
        ID["Verified Concordium Account\n3V77ov...x17rLZ"]
        CIS8["CIS-8 External Key Registry\n<12801, 0>"]
        CIS8004["CIS-8004 Agent Registry\n<12802, 0>"]
        ID -->|"registerExternalKey\n(CIS-8/v1/canonical + EIP-191)"| CIS8
        ID -->|"register / setAgentURI\n(SHA-256 Card Anchor)"| CIS8004
        CIS8 -.->|"externalReference"| CIS8004
    end

    subgraph SentinelTrustedGate["Sentinel Trusted x402 Gate (Node.js / TypeScript)"]
        SDK["@concordium/web-sdk\n+ Agent Registry MCP"]
        GATE["TrustedX402Gate\n(5-Point Policy)"]
        TRAIL["AccountabilityTrail\n(SHA-256 Hash Chain JSONL)"]
        SDK --> GATE
        GATE --> TRAIL
    end

    subgraph TestnetX402["Autonomous x402 Testnet Execution"]
        CARD[".well-known/agent-card.json\n(concordium-badge/v1 + ERC-8004)"]
        EVM["Sentinel Operational Key\n0x5236...BE11525"]
        X402["Testnet x402 Resource\n(eip155:84532)"]
    end

    CIS8004 --> SDK
    CARD --> SDK
    GATE -->|"1. Badge Valid + Hash Match -> Sign PAYMENT-SIGNATURE"| X402
    GATE -->|"2. Tampered / Revoked / Unbound -> BLOCK BEFORE PAYMENT"| TRAIL
    EVM -.->|"Bound via CIS-8"| CIS8
```

### What Problem This Solves
Standard permissionless agent cards (such as raw ERC-8004 entries or anonymous `x402` endpoints) describe *what* an agent does, **not who is legally and cryptographically accountable** if an autonomous agent serves manipulated oracle telemetry or drains a budget.

`sentinel-concordium-trusted-agent` closes that accountability gap in three steps:
1. **CIS-8004 + ERC-8004 Agent Card (`src/agentCard.ts`):** Embeds Concordium's `concordium-badge/v1` extension, W3C `did:ccd` owner identity, ERC-8004 `registrations`, and deterministic SHA-256 `metadata_hash` into `.well-known/agent-card.json`.
2. **CIS-8 Cross-Chain Key Binding (`src/cis8Linker.ts`):** Serializes the exact 249-byte `CIS-8/v1/canonical` binary message and verifies EIP-191 `ethereum-personal-sign` proofs to bind `3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ` to Sentinel Fleet's operational EVM wallet `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525`.
3. **Pre-Payment `Verified by Concordium` Gate (`src/x402TrustedGate.ts` + `src/auditTrail.ts`):** Queries Concordium Testnet (`@concordium/web-sdk` + `agent-registry-mcp.concordium.com/mcp`) **before** signing any `PAYMENT-SIGNATURE`. Tampered hashes, revoked badges, or unbound `payTo` wallets are blocked with zero funds signed, and every decision is persisted in a tamper-evident SHA-256 hash-chained JSONL accountability log (`audit/accountability-trail.jsonl`).

---

## Quick Start & Reproducible End-to-End Demo

```bash
# 1. Install dependencies
npm install

# 2. Run the full live Concordium Testnet E2E demo (gRPC + Agent Registry MCP + x402 Gate + Audit Chain)
npm run demo

# (Optional) Run the deterministic offline demo without internet access
npm run demo:offline

# 3. Run automated unit/integration tests, TypeScript strict check, and ESLint
npm test
npm run typecheck
npm run lint
```

### What `npm run demo` Executes
1. **Live Concordium Testnet Inspection (`@concordium/web-sdk/nodejs`):** Connects to `grpc.testnet.concordium.com:20000` over TLS, verifies the Testnet Genesis Hash (`4221332d...`), checks account `3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ` on-chain, and verifies live contract instances `<12802, 0>` (CIS-8004) and `<12801, 0>` (CIS-8).
2. **Artifact & CIS-8 Proof Generation:** Writes `.well-known/agent-card.json` + `artifacts/cis8004-testnet-registration.json`, computes the wire-hex `CIS-8004.register` payload via Concordium's Agent Registry MCP, and demonstrates a verified 249-byte `CIS-8/v1/canonical` signature cycle in memory.
3. **Live `x402` Trust Gate Enforcement:**
   - **Case A (Unverified / Hash-Mismatched Testnet Badge `JyP9TuVfyJhJganGq2W8d`):** Detects SHA-256 mismatch against on-chain `<12802, 0>` -> **blocks before signing `x402`** (`BLOCKED_HASH_MISMATCH`).
   - **Case B (Valid `Verified by Concordium` Testnet Badge `JyP9WMomMnpViYS5wqbw4`):** Confirms `Active` status, on-chain SHA-256 match, and wallet binding -> **authorizes Testnet `x402` v2 payment (`eip155:84532`)** and verifies `PAYMENT-RESPONSE`.
4. **Tamper-Evident Accountability Verification:** Verifies the cryptographic SHA-256 hash chain across all entries in `audit/accountability-trail.jsonl`.

---

## Signing CIS-8004 & CIS-8 on Concordium Testnet (Browser Wallet Extension)

No private keys are ever pasted into CLI scripts. You have two clean ways to sign with your **Concordium Wallet for Web** extension on **Testnet**:

### Option A — Official Concordium Agent Registry Portal
1. Generate the latest Agent Card and SHA-256 hash:
   ```bash
   npm run card:generate
   ```
2. Host `.well-known/agent-card.json` at `https://sentinelfleet.tech/.well-known/agent-card.json`.
3. Open **[https://agent-registry.concordium.com](https://agent-registry.concordium.com)**, switch network to **Testnet**, and connect **Concordium Wallet** (`3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ`).
4. Submit **Register Agent** (`<12802, 0>`) with `agent_uri` = `https://sentinelfleet.tech/.well-known/agent-card.json` and `metadata_hash` from `artifacts/cis8004-testnet-registration.json`, then bind `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525` via **Link External Key (CIS-8)**.
5. Once minted, set `CONCORDIUM_AGENT_TOKEN_ID=<your_token_id>` and re-run `npm run card:generate` to embed your canonical CIS-2 `tokenAddress`, upload the updated `.well-known/agent-card.json`, and pin its final SHA-256 via `setAgentURI`.

### Option B — Included Localhost Browser-Wallet Signer (`127.0.0.1:4173`)
```bash
npm run wallet:serve
```
Open `http://127.0.0.1:4173` in Chrome/Brave where **Concordium Wallet for Web** (set to **Testnet**) and **MetaMask / Rabby** (`0x5236AB695CFF69D48b4B4bD5d838E8450BE11525`) are installed to sign `CIS-8004.register` (`<12802, 0>`) and `CIS-8.registerExternalKey` (`<12801, 0>`) locally in your browser.

---

## Mainnet Path (Production Rollout Plan)

Promoting Sentinel Fleet's `Verified by Concordium` identity from Testnet to Production requires **zero architectural changes** — only switching network constants (`CONCORDIUM_MAINNET_REFERENCE` in `src/constants.ts`):

1. **Concordium Mainnet Contracts & Chain Anchor:**
   - Switch gRPC endpoint from `grpc.testnet.concordium.com:20000` to `grpc.mainnet.concordium.software:20000` (Genesis `ccd:9dd9ca4d19e9393877d2c44b70f89acb`).
   - Switch **CIS-8 External Key Registry** from `<12801, 0>` -> **`<10081, 0>`** and bind Sentinel Fleet's verified corporate/founder Concordium Mainnet account to `eip155:8453:0x5236AB695CFF69D48b4B4bD5d838E8450BE11525` (`ethereum-personal-sign` over the Mainnet `CIS-8/v1/canonical` digest).
   - Switch **CIS-8004 Agent Registry** from `<12802, 0>` -> **`<10082, 0>`**, mint Sentinel Fleet's Mainnet Agent NFT, publish `https://sentinelfleet.tech/.well-known/agent-card.json` with `tokenAddress`, and pin its SHA-256 via `setAgentURI`.
2. **Production `x402` Settlement Alignment:**
   - Upgrade `TrustedX402Gate` network guard from Base Sepolia (`eip155:84532`) to Base Mainnet (`eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) and Concordium native `@x402/concordium` PLT settlement.
   - Expose `.well-known/agent-card.json` across `sentinelfleet.tech` and `api.sentinelfleet.tech` so any A2A, MCP, or PayAI counterparty can verify `GET https://agent-registry-mcp.concordium.com/v1/badge-check/<badge>?network=mainnet` (`badge_valid: true`) prior to autonomous `x402` settlement.
