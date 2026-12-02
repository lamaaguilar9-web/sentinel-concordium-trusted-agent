# Sentinel Fleet — Concordium Trusted Agent (Testnet — Agent `#1675`)

> **Concordium Trusted Agents Hackathon Submission** — Verifiable ZKP Accountability (`CIS-8004` + `ERC-8004`), Cross-Chain Key Binding (`CIS-8`), and `Verified by Concordium` Payment Gating for Autonomous `x402` DeFi Security Agents.

- **Network Scope:** 100% **Concordium Testnet** (`ccd:4221332d34e1694168c2a0c0b3fd0f27`) + **Base Sepolia Testnet** (`eip155:84532` for `x402` test payments).
- **Zero-Secret Policy:** Private keys, mnemonics, and wallet exports are **never** stored, accepted, or committed in this repository. All real account signatures happen strictly inside browser wallet extensions (**Concordium Wallet for Web** + **MetaMask / Rabby**).
- **Complete Production Isolation:** Standalone repository — never touches or modifies Sentinel Fleet production microservices.

---

## Live On-Chain Verification (Concordium Testnet)

| Layer | Identifier / Contract | Value / Explorer Link |
| :--- | :--- | :--- |
| **Sentinel Agent Token ID** | `CIS-8004` `AgentTokenId` | **`1675`** (`status: Active`) |
| **Sentinel Badge (`tokenAddress`)** | Base58Check `CIS-2` Token | **`JyP9WWZcozovMYLJWWexS`** (`ccd:4221332d34e1694168c2a0c0b3fd0f27/cis-2:JyP9WWZcozovMYLJWWexS`) |
| **Concordium Testnet Owner** | Base58 `AccountAddress` | [`3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ`](https://testnet.ccdscan.io/?dcount=1&dentity=account&daddress=3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ) |
| **Mint & Registration Tx** | Block `#51597057` | [`52878e820c5123c7388e2667af166d582281d9510bd018d14c7dec130b39140f`](https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=52878e820c5123c7388e2667af166d582281d9510bd018d14c7dec130b39140f) |
| **Sentinel Operational Wallet** | Bound via `CIS-8` (`eip155:8453`) | `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525` (`ethereum-personal-sign`, `Active`) |
| **CIS-8004 Agent Registry** | Concordium Testnet `<12802, 0>` | [`<12802, 0>` on CCDScan](https://testnet.ccdscan.io/?dcount=1&dentity=contract&dcontractAddressIndex=12802&dcontractAddressSubIndex=0) |
| **CIS-8 External Key Registry** | Concordium Testnet `<12801, 0>` | [`<12801, 0>` on CCDScan](https://testnet.ccdscan.io/?dcount=1&dentity=contract&dcontractAddressIndex=12801&dcontractAddressSubIndex=0) |
| **Concordium Testnet gRPC** | `@concordium/web-sdk/nodejs` | `grpc.testnet.concordium.com:20000` (TLS) |
| **Agent Registry MCP** | Official Concordium MCP | `https://agent-registry-mcp.concordium.com/mcp` |

---

## Architecture

```mermaid
flowchart LR
    subgraph ConcordiumTestnet["Concordium Testnet (ZKP Identity Layer)"]
        ID["Verified Concordium Account\n3V77ov...x17rLZ"]
        CIS8["CIS-8 External Key Registry\n<12801, 0>"]
        CIS8004["CIS-8004 Agent Registry\n<12802, 0>\nAgent #1675 (JyP9WWZcozovMYLJWWexS)"]
        ID -->|"registerExternalKey\n(CIS-8/v1/canonical + EIP-191)"| CIS8
        ID -->|"register / setAgentURI\n(SHA-256 Card Anchor)"| CIS8004
        CIS8 -.->|"externalReference"| CIS8004
    end

    subgraph SentinelTrustedGate["Sentinel Trusted x402 Gate (Node.js / TypeScript)"]
        SDK["@concordium/web-sdk\n+ Agent Registry MCP"]
        GATE["TrustedX402Gate\n(CIS-8004 + CIS-8 Policy)"]
        TRAIL["AccountabilityTrail\n(SHA-256 Hash Chain JSONL)"]
        SDK --> GATE
        GATE --> TRAIL
    end

    subgraph TestnetX402["Autonomous x402 Testnet Execution"]
        CARD[".well-known/agent-card.json\n(Agent #1675 + ERC-8004)"]
        EVM["Sentinel Operational Key\n0x5236...BE11525"]
        X402["Testnet x402 Resource\n(eip155:84532)"]
    end

    CIS8004 --> SDK
    CARD --> SDK
    GATE -->|"1. Agent #1675 Active + CIS-8 Wallet Match -> Sign PAYMENT-SIGNATURE"| X402
    GATE -->|"2. Tampered / Revoked / Unbound -> BLOCK BEFORE PAYMENT"| TRAIL
    EVM -.->|"Bound on <12801, 0>"| CIS8
```

---

## Quick Start & Reproducible End-to-End Demo

```bash
# 1. Install dependencies
npm install

# 2. Run the full live Concordium Testnet E2E demo against Agent #1675 (JyP9WWZcozovMYLJWWexS)
npm run demo

# (Optional) Run deterministic offline mode without internet access
npm run demo:offline

# 3. Run automated unit/integration tests, TypeScript strict check, and ESLint
npm test
npm run typecheck
npm run lint
```

### What `npm run demo` Executes
1. **Live Concordium Testnet Inspection (`@concordium/web-sdk/nodejs`):** Connects to `grpc.testnet.concordium.com:20000` over TLS, verifies the Testnet Genesis Hash (`4221332d...`), checks account `3V77ovX6oq8WQwGanBeuBLee6JD4Czfm5RewqU4etkzFx17rLZ` on-chain, and verifies live contract instances `<12802, 0>` (CIS-8004) and `<12801, 0>` (CIS-8).
2. **Live Audit of Sentinel Fleet Agent `#1675` (`JyP9WWZcozovMYLJWWexS`):** Queries `<12802, 0>` (`agent_by_token_address`) and `<12801, 0>` (`owner_of_key`), cryptographically derives `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525` directly from the on-chain uncompressed `secp256k1` public key (`044e01...`), confirms `status=Active` and `ownerMatches=true`, and writes `.well-known/agent-card.json`.
3. **Live `x402` Trust Gate Enforcement:**
   - **Case A (Unverified / Hash-Mismatched Testnet Badge `JyP9TuVfyJhJganGq2W8d`):** Detects SHA-256 mismatch against on-chain `<12802, 0>` -> **blocks before signing `x402`** (`BLOCKED_HASH_MISMATCH`).
   - **Case B (Sentinel Fleet Official Agent `#1675` — `JyP9WWZcozovMYLJWWexS`):** Verifies `Active` status on `<12802, 0>` and `Active` CIS-8 binding on `<12801, 0>` matching `payTo = 0x5236AB695CFF69D48b4B4bD5d838E8450BE11525` -> **authorizes Testnet `x402` v2 payment (`eip155:84532`)** and verifies `PAYMENT-RESPONSE`.
4. **Tamper-Evident Accountability Verification:** Verifies the cryptographic SHA-256 hash chain across all entries in `audit/accountability-trail.jsonl`.

---

## Mainnet Path (Production Rollout Plan)

Promoting Sentinel Fleet's `Verified by Concordium` identity from Testnet to Production requires **zero architectural changes** — only switching network constants (`CONCORDIUM_MAINNET_REFERENCE` in `src/constants.ts`):

1. **Concordium Mainnet Contracts & Chain Anchor:**
   - Switch gRPC endpoint from `grpc.testnet.concordium.com:20000` to `grpc.mainnet.concordium.software:20000` (Genesis `ccd:9dd9ca4d19e9393877d2c44b70f89acb`).
   - Switch **CIS-8 External Key Registry** from `<12801, 0>` -> **`<10081, 0>`** and bind Sentinel Fleet's verified corporate/founder Concordium Mainnet account to `eip155:8453:0x5236AB695CFF69D48b4B4bD5d838E8450BE11525`.
   - Switch **CIS-8004 Agent Registry** from `<12802, 0>` -> **`<10082, 0>`**, mint Sentinel Fleet's Mainnet Agent NFT, host `.well-known/agent-card.json` at `https://sentinelfleet.tech/.well-known/agent-card.json`, and pin its SHA-256 via `setAgentURI`.
2. **Production `x402` Settlement Alignment:**
   - Upgrade `TrustedX402Gate` network guard from Base Sepolia (`eip155:84532`) to Base Mainnet (`eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) and Concordium native `@x402/concordium` PLT settlement.
