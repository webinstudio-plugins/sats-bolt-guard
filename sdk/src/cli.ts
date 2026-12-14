#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { validateBase58CheckAddress, validateSegWitAddress } from "./bech32.js";
import { parseBip21Uri } from "./bip21.js";
import { evaluateBolt11Policy } from "./bolt11.js";
import { runDifferentialFuzzer } from "./fuzzer.js";
import { inspectPsbt } from "./psbtGuard.js";

function stringifyBigInt(obj: unknown): string {
  return JSON.stringify(
    obj,
    (_key, value) => (typeof value === "bigint" ? value.toString() : value),
    2,
  );
}

const [, , cmd, arg1, arg2] = process.argv;

switch (cmd) {
  case "validate-addr": {
    if (!arg1) {
      console.error("Usage: sats-bolt-guard validate-addr <bitcoin-address>");
      process.exit(1);
    }
    const lower = arg1.toLowerCase();
    const res =
      lower.startsWith("bc1") || lower.startsWith("tb1") || lower.startsWith("bcrt1")
        ? validateSegWitAddress(arg1)
        : validateBase58CheckAddress(arg1);
    console.log(stringifyBigInt(res));
    process.exit(res.valid ? 0 : 2);
  }
  case "decode-bolt11": {
    if (!arg1) {
      console.error("Usage: sats-bolt-guard decode-bolt11 <bolt11-invoice> [maxSats]");
      process.exit(1);
    }
    const maxSats = arg2 ? BigInt(arg2) : 100_000n;
    const res = evaluateBolt11Policy(arg1, {
      maxAmountMsat: maxSats * 1000n,
      allowZeroAmount: false,
    });
    console.log(stringifyBigInt(res));
    process.exit(res.allowed ? 0 : 2);
  }
  case "inspect-psbt": {
    if (!arg1) {
      console.error("Usage: sats-bolt-guard inspect-psbt <psbt-base64-or-hex> [maxFeeSats]");
      process.exit(1);
    }
    const maxFeeSats = arg2 ? BigInt(arg2) : 10_000n;
    const res = inspectPsbt(arg1, {
      network: "mainnet",
      maxFeeSats,
      maxFeeBps: 500,
      requireWitnessUtxo: true,
    });
    console.log(stringifyBigInt(res));
    process.exit(res.allowed ? 0 : 2);
  }
  case "parse-bip21": {
    if (!arg1) {
      console.error("Usage: sats-bolt-guard parse-bip21 <bitcoin-uri>");
      process.exit(1);
    }
    const res = parseBip21Uri(arg1, { scanMemoForInjection: true });
    console.log(stringifyBigInt(res));
    process.exit(res.allowed ? 0 : 2);
  }
  case "fuzz": {
    const outFile = resolve(arg1 ?? "outputs/fuzz_10k_report.json");
    const report = runDifferentialFuzzer();
    mkdirSync(dirname(outFile), { recursive: true });
    writeFileSync(outPathOr(outFile), JSON.stringify(report, null, 2), "utf8");
    console.log(stringifyBigInt(report));
    process.exit(report.guardCatchRatePct === 100 && report.guardFalsePositives === 0 ? 0 : 2);
  }
  default: {
    console.log(
      [
        "SatsBoltGuard CLI (@webinstudio/sats-bolt-guard)",
        "Commands:",
        "  validate-addr <address>",
        "  decode-bolt11 <invoice> [maxSats]",
        "  inspect-psbt <psbt-b64-or-hex> [maxFeeSats]",
        "  parse-bip21 <bitcoin:uri>",
        "  fuzz [output-json-path]",
      ].join("\n"),
    );
    process.exit(0);
  }
}

function outPathOr(p: string): string {
  return p;
}
