import { createHash } from "node:crypto";
import {
  BECH32_CHARSET,
  convertBits,
  decodeBech32,
  encodeBech32,
  encodeBase58Check,
  encodeSegWitAddress,
} from "./bech32.js";
import type {
  BitcoinNetwork,
  Bolt11GuardDecision,
  Bolt11Policy,
  Bolt11RouteHintHop,
  DecodedBolt11Invoice,
  SecurityFinding,
} from "./types.js";

const MAX_SUPPLY_MSAT = 21_000_000n * 100_000_000_000n; // 21,000,000 BTC in msat

const NETWORK_PREFIXES: ReadonlyArray<{ prefix: string; network: BitcoinNetwork }> = [
  { prefix: "lnbcrt", network: "regtest" },
  { prefix: "lntbs", network: "signet" },
  { prefix: "lnbc", network: "mainnet" },
  { prefix: "lntb", network: "testnet" },
];

function wordsToBigIntBE(words: readonly number[]): bigint {
  let acc = 0n;
  for (const w of words) {
    acc = (acc << 5n) | BigInt(w);
  }
  return acc;
}

function intToWordsBE(value: bigint, minWords = 1): number[] {
  const words: number[] = [];
  let v = value;
  while (v > 0n) {
    words.push(Number(v & 31n));
    v >>= 5n;
  }
  while (words.length < minWords) {
    words.push(0);
  }
  words.reverse();
  return words;
}

function wordsToBytesStrict(words: readonly number[], exactBytes?: number): Uint8Array | null {
  const converted = convertBits(words, 5, 8, false);
  if (converted !== null) {
    if (exactBytes !== undefined && converted.length !== exactBytes) {
      return null;
    }
    return Uint8Array.from(converted);
  }
  // BOLT #11 specifies trailing zero padding when converting 5-bit tag fields to bytes.
  // Re-verify manually while rejecting non-zero padding bits.
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const w of words) {
    acc = (acc << 5) | w;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  if (bits > 0) {
    const remMask = (1 << bits) - 1;
    if ((acc & remMask) !== 0) {
      return null;
    }
  }
  if (exactBytes !== undefined && out.length !== exactBytes) {
    return null;
  }
  return Uint8Array.from(out);
}

function parseBolt11AmountMsat(
  amountPart: string,
): { ok: true; amountMsat: bigint | null } | { ok: false; code: string; error: string } {
  if (amountPart.length === 0) {
    return { ok: true, amountMsat: null };
  }

  const match = /^([0-9]+)([munp])?$/.exec(amountPart);
  if (!match) {
    return {
      ok: false,
      code: "BOLT11_INVALID_AMOUNT_SYNTAX",
      error: `Invalid BOLT11 amount/multiplier syntax '${amountPart}'`,
    };
  }

  const digits = match[1]!;
  const multiplier = match[2];

  if (digits.length > 1 && digits.startsWith("0")) {
    return {
      ok: false,
      code: "BOLT11_LEADING_ZERO_AMOUNT",
      error: `Leading zeros in BOLT11 amount '${amountPart}' are invalid`,
    };
  }

  const num = BigInt(digits);
  if (num <= 0n) {
    return {
      ok: false,
      code: "BOLT11_NON_POSITIVE_AMOUNT",
      error: `BOLT11 amount '${amountPart}' must be strictly positive`,
    };
  }

  let msat: bigint;
  switch (multiplier) {
    case undefined:
      msat = num * 100_000_000_000n;
      break;
    case "m":
      msat = num * 100_000_000n;
      break;
    case "u":
      msat = num * 100_000n;
      break;
    case "n":
      msat = num * 100n;
      break;
    case "p":
      if (num % 10n !== 0n) {
        return {
          ok: false,
          code: "BOLT11_SUB_MSAT_PRECISION",
          error: `Pico-BTC amount '${amountPart}' is not divisible by 10 (sub-millisatoshi trap forbidden by BOLT #11)`,
        };
      }
      msat = num / 10n;
      break;
    default:
      return {
        ok: false,
        code: "BOLT11_INVALID_MULTIPLIER",
        error: `Unknown BOLT11 multiplier '${multiplier}'`,
      };
  }

  if (msat > MAX_SUPPLY_MSAT) {
    return {
      ok: false,
      code: "BOLT11_AMOUNT_OVERFLOW",
      error: `BOLT11 amount ${msat.toString()} msat exceeds 21,000,000 BTC hard cap`,
    };
  }

  return { ok: true, amountMsat: msat };
}

function decodeFallbackAddress(words: readonly number[], network: BitcoinNetwork): string | undefined {
  if (words.length < 2) return undefined;
  const version = words[0]!;
  const payload = wordsToBytesStrict(words.slice(1));
  if (!payload) return undefined;

  if (version <= 16) {
    const hrp = network === "mainnet" ? "bc" : network === "regtest" ? "bcrt" : "tb";
    try {
      return encodeSegWitAddress(hrp, version, payload);
    } catch {
      return undefined;
    }
  }
  if (version === 17 && payload.length === 20) {
    return encodeBase58Check(network === "mainnet" ? 0x00 : 0x6f, payload);
  }
  if (version === 18 && payload.length === 20) {
    return encodeBase58Check(network === "mainnet" ? 0x05 : 0xc4, payload);
  }
  return undefined;
}

export function decodeBolt11Invoice(rawInput: string): DecodedBolt11Invoice {
  const findings: SecurityFinding[] = [];
  const raw = rawInput.trim();
  const normalized = raw.toLowerCase().startsWith("lightning:")
    ? raw.slice("lightning:".length)
    : raw;

  if (normalized.length === 0) {
    return {
      valid: false,
      raw: rawInput,
      findings,
      errorCode: "BOLT11_EMPTY",
      error: "Empty BOLT11 invoice string",
    };
  }

  // BOLT #11 explicitly relaxes BIP-173's 90-character cap while keeping Bech32 (const = 1)
  const bech = decodeBech32(normalized, { maxLength: 8192 });
  if (!bech.valid || !bech.hrp || !bech.words) {
    return {
      valid: false,
      raw: rawInput,
      findings,
      errorCode: bech.errorCode ?? "BOLT11_BECH32_INVALID",
      error: bech.error ?? "Invalid Bech32 BOLT11 invoice",
    };
  }

  if (bech.encoding !== "bech32") {
    return {
      valid: false,
      raw: rawInput,
      hrp: bech.hrp,
      findings,
      errorCode: "BOLT11_WRONG_CHECKSUM_TYPE",
      error: "BOLT11 invoices MUST use Bech32 checksum (const=1), not Bech32m",
    };
  }

  const matchedNet = NETWORK_PREFIXES.find((p) => bech.hrp!.startsWith(p.prefix));
  if (!matchedNet) {
    return {
      valid: false,
      raw: rawInput,
      hrp: bech.hrp,
      findings,
      errorCode: "BOLT11_UNKNOWN_PREFIX",
      error: `Unknown BOLT11 network prefix in HRP '${bech.hrp}'`,
    };
  }

  const amountPart = bech.hrp.slice(matchedNet.prefix.length);
  const amountParsed = parseBolt11AmountMsat(amountPart);
  if (!amountParsed.ok) {
    return {
      valid: false,
      raw: rawInput,
      hrp: bech.hrp,
      network: matchedNet.network,
      currencyPrefix: matchedNet.prefix,
      findings,
      errorCode: amountParsed.code,
      error: amountParsed.error,
    };
  }

  const words = bech.words;
  if (words.length < 7 + 104) {
    return {
      valid: false,
      raw: rawInput,
      hrp: bech.hrp,
      network: matchedNet.network,
      findings,
      errorCode: "BOLT11_TOO_SHORT",
      error: `BOLT11 data part too short (${words.length} words; minimum 111 for timestamp + 65B signature)`,
    };
  }

  const timestamp = Number(wordsToBigIntBE(words.slice(0, 7)));
  const sigWords = words.slice(words.length - 104);
  const sigBytes = convertBits(sigWords, 5, 8, false);
  if (!sigBytes || sigBytes.length !== 65) {
    return {
      valid: false,
      raw: rawInput,
      hrp: bech.hrp,
      network: matchedNet.network,
      findings,
      errorCode: "BOLT11_INVALID_SIGNATURE_STRUCTURE",
      error: "Failed to decode 65-byte BOLT11 signature + recovery flag",
    };
  }

  const recoveryId = sigBytes[64]!;
  if (recoveryId < 0 || recoveryId > 3) {
    return {
      valid: false,
      raw: rawInput,
      hrp: bech.hrp,
      network: matchedNet.network,
      findings,
      errorCode: "BOLT11_INVALID_RECOVERY_ID",
      error: `BOLT11 signature recovery ID ${recoveryId} out of valid secp256k1 range (0..3)`,
    };
  }

  const signatureHex = Buffer.from(sigBytes.slice(0, 64)).toString("hex");
  const dataWithoutSig = words.slice(0, words.length - 104);
  const signingDataBytes = convertBits(dataWithoutSig, 5, 8, true);
  if (!signingDataBytes) {
    return {
      valid: false,
      raw: rawInput,
      findings,
      errorCode: "BOLT11_DIGEST_ERROR",
      error: "Unable to serialize BOLT11 signing payload",
    };
  }
  const signingDigestHex = createHash("sha256")
    .update(Buffer.from(bech.hrp, "ascii"))
    .update(Uint8Array.from(signingDataBytes))
    .digest("hex");

  const taggedWords = words.slice(7, words.length - 104);
  let cursor = 0;
  let paymentHashCount = 0;
  let paymentHashHex: string | undefined;
  let paymentSecretHex: string | undefined;
  let description: string | undefined;
  let descriptionHashHex: string | undefined;
  let payeePubkeyHex: string | undefined;
  let expirySeconds = 3600;
  let minFinalCltvExpiry = 18;
  let fallbackAddress: string | undefined;
  const routeHints: Bolt11RouteHintHop[] = [];

  while (cursor < taggedWords.length) {
    if (cursor + 3 > taggedWords.length) {
      return {
        valid: false,
        raw: rawInput,
        hrp: bech.hrp,
        network: matchedNet.network,
        findings,
        errorCode: "BOLT11_TRUNCATED_TAG_HEADER",
        error: `Truncated BOLT11 tagged field header at word offset ${cursor}`,
      };
    }

    const typeWord = taggedWords[cursor]!;
    const tagChar = BECH32_CHARSET[typeWord]!;
    const dataLen = (taggedWords[cursor + 1]! << 5) | taggedWords[cursor + 2]!;
    cursor += 3;

    if (cursor + dataLen > taggedWords.length) {
      return {
        valid: false,
        raw: rawInput,
        hrp: bech.hrp,
        network: matchedNet.network,
        findings,
        errorCode: "BOLT11_TRUNCATED_TAG_BODY",
        error: `Truncated BOLT11 tag '${tagChar}' expecting ${dataLen} words`,
      };
    }

    const bodyWords = taggedWords.slice(cursor, cursor + dataLen);
    cursor += dataLen;

    switch (tagChar) {
      case "p": {
        paymentHashCount++;
        if (dataLen !== 52) {
          return {
            valid: false,
            raw: rawInput,
            hrp: bech.hrp,
            network: matchedNet.network,
            findings,
            errorCode: "BOLT11_INVALID_PAYMENT_HASH_LEN",
            error: `BOLT11 'p' tag must be 52 words (32 bytes), got ${dataLen}`,
          };
        }
        const bytes = wordsToBytesStrict(bodyWords, 32);
        if (!bytes) {
          return {
            valid: false,
            raw: rawInput,
            findings,
            errorCode: "BOLT11_INVALID_PAYMENT_HASH",
            error: "Malformed 'p' payment hash bit padding",
          };
        }
        paymentHashHex = Buffer.from(bytes).toString("hex");
        break;
      }
      case "s": {
        if (dataLen === 52) {
          const bytes = wordsToBytesStrict(bodyWords, 32);
          if (bytes) {
            paymentSecretHex = Buffer.from(bytes).toString("hex");
          }
        }
        break;
      }
      case "d": {
        const bytes = wordsToBytesStrict(bodyWords);
        if (!bytes) {
          return {
            valid: false,
            raw: rawInput,
            findings,
            errorCode: "BOLT11_INVALID_DESCRIPTION",
            error: "Malformed 'd' description tag bit padding",
          };
        }
        description = Buffer.from(bytes).toString("utf8");
        break;
      }
      case "h": {
        if (dataLen === 52) {
          const bytes = wordsToBytesStrict(bodyWords, 32);
          if (bytes) {
            descriptionHashHex = Buffer.from(bytes).toString("hex");
          }
        }
        break;
      }
      case "x": {
        expirySeconds = Number(wordsToBigIntBE(bodyWords));
        break;
      }
      case "c": {
        minFinalCltvExpiry = Number(wordsToBigIntBE(bodyWords));
        break;
      }
      case "n": {
        if (dataLen === 53) {
          const bytes = wordsToBytesStrict(bodyWords, 33);
          if (bytes) {
            payeePubkeyHex = Buffer.from(bytes).toString("hex");
          }
        }
        break;
      }
      case "f": {
        fallbackAddress = decodeFallbackAddress(bodyWords, matchedNet.network);
        break;
      }
      case "r": {
        const bytes = wordsToBytesStrict(bodyWords);
        if (!bytes || bytes.length === 0 || bytes.length % 51 !== 0) {
          findings.push({
            code: "BOLT11_MALFORMED_ROUTE_HINT",
            severity: "HIGH",
            field: "r",
            message: `Routing hint byte length ${bytes?.length ?? -1} is not a multiple of 51 bytes`,
          });
        } else {
          const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
          for (let off = 0; off < bytes.length; off += 51) {
            const pubkeyHex = Buffer.from(bytes.subarray(off, off + 33)).toString("hex");
            const shortChannelIdHex = Buffer.from(bytes.subarray(off + 33, off + 41)).toString(
              "hex",
            );
            const feeBaseMsat = view.getUint32(off + 41, false);
            const feeProportionalMillionths = view.getUint32(off + 45, false);
            const cltvExpiryDelta = view.getUint16(off + 49, false);
            routeHints.push({
              pubkeyHex,
              shortChannelIdHex,
              feeBaseMsat,
              feeProportionalMillionths,
              cltvExpiryDelta,
            });
          }
        }
        break;
      }
      default:
        // Unknown or optional tags (e.g., '9' feature bits, 'm' metadata) are ignored per BOLT #11
        break;
    }
  }

  if (paymentHashCount !== 1 || !paymentHashHex) {
    return {
      valid: false,
      raw: rawInput,
      hrp: bech.hrp,
      network: matchedNet.network,
      findings,
      errorCode: "BOLT11_MISSING_OR_DUPLICATE_PAYMENT_HASH",
      error: `BOLT11 invoice must contain exactly one 'p' payment hash tag (found ${paymentHashCount})`,
    };
  }

  if (description !== undefined && descriptionHashHex !== undefined) {
    findings.push({
      code: "BOLT11_CONFLICTING_DESCRIPTION_TAGS",
      severity: "MEDIUM",
      message: "Invoice contains both 'd' description and 'h' description_hash tags",
    });
  }

  const amountMsat = amountParsed.amountMsat;
  const amountSats = amountMsat === null ? null : amountMsat / 1000n;

  return {
    valid: true,
    raw: rawInput,
    hrp: bech.hrp,
    network: matchedNet.network,
    currencyPrefix: matchedNet.prefix,
    amountMsat,
    amountSats,
    timestamp,
    expirySeconds,
    expiresAt: timestamp + expirySeconds,
    paymentHashHex,
    paymentSecretHex,
    description,
    descriptionHashHex,
    payeePubkeyHex,
    minFinalCltvExpiry,
    fallbackAddress,
    routeHints,
    signatureHex,
    recoveryId,
    signingDigestHex,
    findings,
  };
}

export function evaluateBolt11Policy(
  rawInvoice: string,
  policy: Bolt11Policy = {},
): Bolt11GuardDecision {
  const invoice = decodeBolt11Invoice(rawInvoice);
  const findings: SecurityFinding[] = [...invoice.findings];

  if (!invoice.valid) {
    findings.push({
      code: invoice.errorCode ?? "BOLT11_INVALID",
      severity: "CRITICAL",
      message: invoice.error ?? "Invalid BOLT11 invoice",
    });
    return {
      allowed: false,
      invoice,
      findings,
      reasons: findings.map((f) => `${f.code}: ${f.message}`),
    };
  }

  if (policy.expectedNetwork && invoice.network !== policy.expectedNetwork) {
    findings.push({
      code: "BOLT11_NETWORK_MISMATCH",
      severity: "CRITICAL",
      message: `Invoice network '${invoice.network}' mismatches policy '${policy.expectedNetwork}'`,
    });
  }

  const allowZero = policy.allowZeroAmount ?? false;
  if (invoice.amountMsat === null && !allowZero) {
    findings.push({
      code: "BOLT11_ZERO_AMOUNT_BLOCKED",
      severity: "CRITICAL",
      message: "Amountless (zero-amount) BOLT11 invoice blocked to prevent open-drain execution",
    });
  }

  if (
    policy.maxAmountMsat !== undefined &&
    invoice.amountMsat !== null &&
    invoice.amountMsat !== undefined &&
    invoice.amountMsat > policy.maxAmountMsat
  ) {
    findings.push({
      code: "BOLT11_AMOUNT_EXCEEDS_CAP",
      severity: "CRITICAL",
      message: `Invoice amount ${invoice.amountMsat.toString()} msat exceeds cap ${policy.maxAmountMsat.toString()} msat`,
    });
  }

  if (policy.nowUnixSeconds !== undefined && invoice.expiresAt !== undefined) {
    if (policy.nowUnixSeconds > invoice.expiresAt) {
      findings.push({
        code: "BOLT11_EXPIRED",
        severity: "HIGH",
        message: `Invoice expired at ${invoice.expiresAt} (now=${policy.nowUnixSeconds})`,
      });
    }
  }

  const maxBaseFee = policy.maxRouteHintBaseFeeMsat ?? 10_000; // 10 sats default
  const maxPropPpm = policy.maxRouteHintProportionalPpm ?? 5_000; // 0.5% default
  for (const hop of invoice.routeHints ?? []) {
    if (hop.feeBaseMsat > maxBaseFee || hop.feeProportionalMillionths > maxPropPpm) {
      findings.push({
        code: "BOLT11_ROUTE_HINT_FEE_SIPHON",
        severity: "HIGH",
        field: "r",
        message: `Suspicious routing hint fee (base=${hop.feeBaseMsat} msat, ppm=${hop.feeProportionalMillionths}) exceeds thresholds (${maxBaseFee} msat, ${maxPropPpm} ppm)`,
      });
    }
  }

  const maxCltv = policy.maxMinFinalCltvExpiry ?? 2016;
  if (invoice.minFinalCltvExpiry !== undefined && invoice.minFinalCltvExpiry > maxCltv) {
    findings.push({
      code: "BOLT11_EXCESSIVE_CLTV_LOCK",
      severity: "HIGH",
      field: "c",
      message: `min_final_cltv_expiry ${invoice.minFinalCltvExpiry} exceeds max ${maxCltv} blocks`,
    });
  }

  const blocking = findings.filter(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH",
  );
  return {
    allowed: blocking.length === 0,
    invoice,
    findings,
    reasons: blocking.map((f) => `${f.code}: ${f.message}`),
  };
}

export interface BuildBolt11Params {
  network?: BitcoinNetwork;
  amountPart?: string; // e.g., "100u", "50000n", "" for amountless
  timestamp: number;
  paymentHashHex: string;
  description?: string;
  expirySeconds?: number;
  minFinalCltvExpiry?: number;
  routeHints?: Bolt11RouteHintHop[];
  recoveryId?: number;
}

function makeTag(char: string, bodyWords: number[]): number[] {
  const typeWord = BECH32_CHARSET.indexOf(char);
  if (typeWord < 0) throw new Error(`Invalid BOLT11 tag char: ${char}`);
  const len = bodyWords.length;
  return [typeWord, (len >>> 5) & 31, len & 31, ...bodyWords];
}

/**
 * Deterministic BOLT #11 structural test-invoice builder (valid Bech32 checksum, exact tag layout,
 * deterministic 65-byte placeholder signature + recoveryId) for unit tests, L402 demos, and fuzzing.
 */
export function buildTestBolt11Invoice(params: BuildBolt11Params): string {
  const net = params.network ?? "mainnet";
  const prefix =
    net === "mainnet"
      ? "lnbc"
      : net === "testnet"
        ? "lntb"
        : net === "regtest"
          ? "lnbcrt"
          : "lntbs";
  const hrp = `${prefix}${params.amountPart ?? ""}`;

  const dataWords: number[] = [];
  // 7-word timestamp
  dataWords.push(...intToWordsBE(BigInt(params.timestamp), 7));

  // 'p' tag (32-byte payment hash)
  const pBytes = Buffer.from(params.paymentHashHex, "hex");
  if (pBytes.length !== 32) {
    throw new Error("paymentHashHex must be 32 bytes (64 hex chars)");
  }
  const pWords = convertBits(Array.from(pBytes), 8, 5, true)!;
  dataWords.push(...makeTag("p", pWords));

  // 'd' description tag
  if (params.description !== undefined) {
    const dBytes = Buffer.from(params.description, "utf8");
    const dWords = convertBits(Array.from(dBytes), 8, 5, true)!;
    dataWords.push(...makeTag("d", dWords));
  }

  // 'x' expiry tag
  if (params.expirySeconds !== undefined) {
    dataWords.push(...makeTag("x", intToWordsBE(BigInt(params.expirySeconds), 1)));
  }

  // 'c' min_final_cltv_expiry tag
  if (params.minFinalCltvExpiry !== undefined) {
    dataWords.push(...makeTag("c", intToWordsBE(BigInt(params.minFinalCltvExpiry), 1)));
  }

  // 'r' routing hints
  if (params.routeHints && params.routeHints.length > 0) {
    const buf = new Uint8Array(params.routeHints.length * 51);
    const view = new DataView(buf.buffer);
    params.routeHints.forEach((hop, idx) => {
      const off = idx * 51;
      buf.set(Buffer.from(hop.pubkeyHex, "hex").subarray(0, 33), off);
      buf.set(Buffer.from(hop.shortChannelIdHex, "hex").subarray(0, 8), off + 33);
      view.setUint32(off + 41, hop.feeBaseMsat, false);
      view.setUint32(off + 45, hop.feeProportionalMillionths, false);
      view.setUint16(off + 49, hop.cltvExpiryDelta, false);
    });
    const rWords = convertBits(Array.from(buf), 8, 5, true)!;
    dataWords.push(...makeTag("r", rWords));
  }

  // Deterministic 65-byte signature structure (SHA256(hrp||data) doubled + recoveryId)
  const preBytes = convertBits(dataWords, 5, 8, true)!;
  const h1 = createHash("sha256")
    .update(Buffer.from(hrp, "ascii"))
    .update(Uint8Array.from(preBytes))
    .digest();
  const h2 = createHash("sha256").update(h1).digest();
  const sig65 = new Uint8Array(65);
  sig65.set(h1, 0);
  sig65.set(h2, 32);
  sig65[64] = (params.recoveryId ?? 0) & 0x03;

  const sigWords = convertBits(Array.from(sig65), 8, 5, true)!;
  dataWords.push(...sigWords);

  return encodeBech32(hrp, dataWords, "bech32");
}
