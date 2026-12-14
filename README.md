# SatsBoltGuard (`@webinstudio/sats-bolt-guard`)

> **Zero-Dependency Strict `BIP-173` / `BIP-350` / `BIP-21` / `BOLT #11` / `BIP-174 PSBT` Security Parser, `10,000`-Vector Differential Fuzzer & Spend-Capped `L402` Autonomous Payment Firewall for Bitcoin & Lightning**

- **Maintainer:** WebinStudio (`웹인스튜디오`, Business Reg. `145-65-00656`, Founder `Juhan Lee`, Republic of Korea)
- **License:** MIT (`LICENSE`)
- **Runtime Dependencies:** **`0`** (`"dependencies": {}` — pure TypeScript + Node.js built-in `node:crypto` & `node:http`)
- **Grant Target:** OpenSats General Fund (`$35,000 USD` in 100% Pass-Through BTC, 0% Fee, Q1 2027 Reopen `2027-01-01 ~ 01-07`)

---

## Core Security Modules (`sdk/src/`)

| Module | Specification / Scope | Verified Defenses |
|---|---|---|
| [`bech32.ts`](sdk/src/bech32.ts) | **BIP-173** Bech32, **BIP-350** Bech32m, **BIP-341** Taproot, **Base58Check** | Bit-for-bit official BIP-173 & BIP-350 vectors (`scriptPubKey` derivation), rejects Bech32/Bech32m confusion, mixed-case, invalid witness lengths, non-zero bit padding, and bad Base58Check checksums. |
| [`bolt11.ts`](sdk/src/bolt11.ts) | **BOLT #11** Lightning Payment Requests | Verified against verbatim `lightning/bolts` spec vectors; exact `BigInt` msat parsing (`m`/`u`/`n`/`p`), blocks amountless open-drain invoices, sub-msat `p` traps, `>21M BTC` overflows, expired replays, `r` routing-hint fee siphoning, and excessive `c` CLTV lockups; extracts 65-byte sig + recovery ID and signing digest. |
| [`psbtGuard.ts`](sdk/src/psbtGuard.ts) | **BIP-174** Binary PSBT v0 (`0x70736274ff`) | Strict `CompactSize` key-value & raw unsigned tx binary parser; blocks missing `WITNESS_UTXO`, excessive miner fees (`maxFeeSats` & `maxFeeBps`), `SIGHASH_NONE`/`SINGLE`/`ANYONECANPAY` downgrades, silent `OP_RETURN` burns, dust outputs (`<546` / `<330` P2TR), negative fees, and unwhitelisted change-hijack outputs. |
| [`bip21.ts`](sdk/src/bip21.ts) | **BIP-21** Unified `bitcoin:` URI | Exact string-to-`BigInt` decimal BTC -> satoshi conversion (zero float drift); rejects duplicate query parameters, unknown mandatory `req-*` parameters, illegal `//` / `#` syntax, and on-chain vs. embedded `lightning=` amount mismatches. |
| [`firewall.ts`](sdk/src/firewall.ts) | Payment Prompt-Injection & Spoof Guard | Detects EN/KR/Base64 payment override & wallet-drain directives, Cyrillic/Greek homoglyphs, zero-width & Unicode BiDi control overrides, and runtime recipient substitution. |
| [`l402Guard.ts`](sdk/src/l402Guard.ts) | **L402** (`HTTP 402 -> 200 / 403`) | Client spend-capped firewall + `node:http` server middleware verifying HMAC-SHA256 chained macaroons, macaroon-to-invoice `payment_hash` coupling, `SHA-256(preimage) === payment_hash`, replay prevention, host allowlists, and per-request + rolling-window sat caps. |
| [`auditChain.ts`](sdk/src/auditChain.ts) | Tamper-Evident Audit Ledger | Canonical JSON + `SHA-256` `prevHash` chain + `Ed25519` detached signatures via Node `node:crypto`, detecting any record modification, reordering, or deletion. |
| [`fuzzer.ts`](sdk/src/fuzzer.ts) | `10,000`-Vector Differential Fuzzer | Deterministic (`seed = 0x5A75B017`) differential harness across 14 classes (12 adversarial + 2 benign controls) outputting [`sdk/outputs/fuzz_10k_report.json`](sdk/outputs/fuzz_10k_report.json). |

---

## Verified Local Results (`2026-12-14`)

- **TypeScript Strict Check (`tsc --noEmit`):** `0` errors
- **Production Build (`npm run build`):** `0` errors
- **Vitest Suite (`vitest run --minWorkers=1 --maxWorkers=2`):** **`26 / 26` tests (`100% PASS`)** in `933 ms` (includes live loopback `127.0.0.1` HTTP L402 `402 -> 200 / 403` test)
- **10,000-Vector Differential Fuzzer (`npm run fuzz`):**
  - Adversarial Catch Rate: **`9,000 / 9,000` (`100.00%`)**
  - Benign False-Positive Rate: **`0 / 1,000` (`0.00%`)**
  - Naive Regex/URL Baseline Missed: **`9,000 / 9,000` (`100.00%`)**
  - Runtime / Throughput: **`357.03 ms`** (**`28,009 vectors/sec`**)
  - Peak Process RSS: **`62.2 MB`**

## Quickstart

```bash
cd sdk
npm install
npm run typecheck
npm run build
npm test
npm run fuzz

# CLI Examples
node dist/cli.js validate-addr BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4
node dist/cli.js decode-bolt11 lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpuaztrnwngzn3kdzw5hydlzf03qdgm2hdq27cqv3agm2awhz5se903vruatfhq77w3ls4evs3ch9zw97j25emudupq63nyw24cg27h2rspfj9srp 300000
```

## Honest Toolchain Disclosure (`rust-spec/`)

Because `rustc` and `cargo` were not installed on the build host at `2026-12-14`, [`rust-spec/`](rust-spec/README.md) is clearly labeled as an **uncompiled Milestone-1 `#![no_std]` Rust reference blueprint**. All compiled and cryptographically verified execution today runs in [`sdk/`](sdk/).

## Repository Map

- [`COMPETITION_INTEL.md`](COMPETITION_INTEL.md) — Verified OpenSats rules, cadence, and normative BIP/BOLT vectors
- [`OPENSATS_GRANT_APPLICATION_COPYPASTE.md`](OPENSATS_GRANT_APPLICATION_COPYPASTE.md) — 1:1 copy-paste OpenSats General Fund application (`$35,000 USD` in BTC)
- [`DEPLOY_AND_SUBMIT.md`](DEPLOY_AND_SUBMIT.md) — Exact `2027-01-02` portal reopen submission checklist
- [`release/WebinStudio_SatsBoltGuard_OpenSats_Deck.pdf`](release/WebinStudio_SatsBoltGuard_OpenSats_Deck.pdf) — Visual-QA'd 8-slide 16:9 reviewer PDF deck (`0/8` overflow)
- [`BUILD_REPORT.md`](BUILD_REPORT.md) — Complete verification, test-vector, fuzzing, PDF QA, and firewall audit report
- [`LICENSE`](LICENSE) — MIT License
