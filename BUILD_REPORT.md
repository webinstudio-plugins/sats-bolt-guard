# Build & Verification Report — SatsBoltGuard (OpenSats General Fund `$35,000 USD` Pack)

**Build Date:** `2026-12-14`  
**Organization:** WebinStudio (`웹인스튜디오`, Business Reg. `145-65-00656`, Founder `Juhan Lee`, Republic of Korea)  
**Workspace:** `C:\Users\user\Desktop\work\수익실행_202612\opensats-btc-grants-35k\`  
**Distribution Mode:** 100% Local (no live GitHub push or portal submission executed)

---

## 1. Environment & Honest Toolchain Disclosure

| Component | Verified Status |
|---|---|
| Runtime | Node.js `v24.22.1`, npm `11.19.1` |
| External Runtime npm Dependencies (`sdk/package.json`) | **`0`** (`"dependencies": {}`) |
| Hardware Guard | `CUDA_VISIBLE_DEVICES=""`, `OMP_NUM_THREADS=2`, Vitest `--minWorkers=1 --maxWorkers=2`, Headless Chrome `--disable-gpu`, Peak RSS `62.2 MB` (`< 500 MB`) |
| Rust Toolchain (`rustc` / `cargo`) | **Not installed** on build host (`RUST_NOT_INSTALLED`). Therefore `rust-spec/` is explicitly disclosed as an **uncompiled Milestone-1 `#![no_std]` Rust blueprint**, while `sdk/` is **100% locally compiled and verified**. |

---

## 2. Official Specification & Cryptographic Verification Matrix

### A. BIP-173 (Bech32) & BIP-350 (Bech32m) Official Vectors
- `BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4` -> `bech32`, P2WPKH, `scriptPubKey = 0014751e76e8199196d454941c45d1b3a323f1433bd6` (**PASS**)
- `tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7` -> `bech32`, P2WSH, `scriptPubKey = 00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262` (**PASS**)
- `bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y` -> `bech32m`, v1 (40B), `scriptPubKey = 5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6` (**PASS**)
- `BC1SW50QGDZ25J` -> `bech32m`, v16, `scriptPubKey = 6002751e` (**PASS**)
- `bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs` -> `bech32m`, v2, `scriptPubKey = 5210751e76e8199196d454941c45d1b3a323` (**PASS**)
- `tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c` -> `bech32m`, Taproot P2TR (32B), `scriptPubKey = 5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433` (**PASS**)
- Invalid BIP-173/350 strings (`M1VUXWEZ`, `qyrz8wqd2c9m`, `1qyrz8wqd2c9m`, `y1b0jsk6g`, `lt1igcx5c0`, mixed-case, v0-as-Bech32m, v1-as-Bech32, 21-byte v0) -> **100% REJECTED** with normative error codes.

### B. BOLT #11 Official Spec Vectors (`lightning/bolts/11-payment-encoding.md`)
- Vector #1 (`lnbc1pvjluez...ylcqca784w`): `network=mainnet`, `amountMsat=null`, `timestamp=1496314658`, `paymentHash=00010203...0102`, wire-decoded `description="Please consider supporting this project"`, 65B signature + recovery ID extracted -> **Blocked by strict spend-capped policy (`BOLT11_ZERO_AMOUNT_BLOCKED`)**.
- Vector #2 (`lnbc2500u1pvjluez...rspfj9srp`): `network=mainnet`, `amountMsat=250000000n` (`250,000 sats`), `timestamp=1496314658`, `expirySeconds=60`, `description="1 cup coffee"`, `paymentHash=00010203...0102` -> **Exact Match**; allowed before expiry, blocked after expiry (`BOLT11_EXPIRED`).

### C. BIP-174 Binary PSBT & Live Loopback HTTP L402 Integration
- Validated raw binary `0x70736274ff` parsing, `CompactSize` maps, exact `sum(in) - sum(out)` fees (`800 sats`), Taproot `330`-sat vs. P2WPKH `546`-sat dust bounds, and rejection of bad magic, missing `WITNESS_UTXO`, negative fees, excessive fees, `SIGHASH_NONE`/`SINGLE`/`ANYONECANPAY`, `OP_RETURN` burns, unwhitelisted change-hijack outputs, and trailing bytes.
- Verified real local `127.0.0.1` HTTP `402 -> 200 / 403` L402 middleware flow: blocked over-cap/prompt-injected 402 challenge (`0 sats` spent), settled compliant 500-sat challenge via genuine `SHA-256(preimage) === payment_hash` (`200 OK`), rejected replayed & forged credentials (`403 Forbidden`), enforced rolling window cap, blocked macaroon-vs-invoice swap attacks, and verified client & server `Ed25519 + SHA-256` hash-chained audit ledgers.

---

## 3. Build, Test & 10,000-Vector Differential Fuzz Metrics

| Check | Command | Verified Result |
|---|---|---|
| TypeScript Typecheck | `npm.cmd run typecheck` | **0 errors** |
| ESM + `.d.ts` Build | `npm.cmd run build` | **0 errors** |
| Vitest Suite | `npm.cmd test` (`--minWorkers=1 --maxWorkers=2`) | **26 / 26 PASS (`100%`)**, `933 ms` |
| 10k Differential Fuzzer | `npm.cmd run fuzz` (`seed = 0x5A75B017`) | **10,000 vectors** (`9,000` adversarial across 12 classes + `1,000` benign across 2 classes) |
| Adversarial Catch Rate | `sdk/outputs/fuzz_10k_report.json` | **`9,000 / 9,000` (`100.00%`)** |
| Benign False Positives | `sdk/outputs/fuzz_10k_report.json` | **`0 / 1,000` (`0.00%`)** |
| Naive Baseline Misses | `sdk/outputs/fuzz_10k_report.json` | **`9,000 / 9,000` (`100.00%` missed)** |
| Throughput & Peak RSS | `sdk/outputs/fuzz_10k_report.json` | **`28,009 vectors/sec`** (`357.03 ms`), **`62.2 MB` Peak RSS** |

---

## 4. 8-Slide 16:9 Reviewer PDF Visual & DOM QA

- **Artifact:** `release/WebinStudio_SatsBoltGuard_OpenSats_Deck.pdf` (`343,892` bytes, `8` pages, `1280px × 720px`)
- **Automated DOM & Footer-Gap QA (`release/pdf_qa_report.json`):** `0 / 8` slide overflows, `0` child overflows, `0` footer overlaps (`bodyBottomGap >= 12px` on every content slide).
- **Visual PNG Inspection (`release/qa_slides/slide_01.png` ~ `slide_08.png`):** All 8 rendered PNGs inspected via `read_file`; caught and fixed a Slide 4 card-to-footer spacing issue, Slide 1 meta-chip wrapping, and inline code-pill line breaks, then re-rendered and re-verified visually.

---

## 5. Tax Firewall & Pure Bitcoin/Lightning Hygiene Audits

- **Tax & Privacy Firewall Grep:** Verified **`0` cross-entity hits** across all project files (strictly attributed to `WebinStudio`, `145-65-00656`, `Juhan Lee`, Republic of Korea).
- **Pure Bitcoin/Lightning Ethos Grep:** Verified **`0` unrelated ecosystem/token hits** across all source code, tests, docs, application copy, and PDF deck HTML.
