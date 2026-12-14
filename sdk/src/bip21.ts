import { validateBase58CheckAddress, validateSegWitAddress } from "./bech32.js";
import { evaluateBolt11Policy } from "./bolt11.js";
import { scanUntrustedPaymentText, verifyNoDestinationSubstitution } from "./firewall.js";
import type { Bip21ParseResult, Bip21Policy, BitcoinNetwork, SecurityFinding } from "./types.js";

const MAX_SUPPLY_SATS = 21_000_000n * 100_000_000n;

/**
 * Exact decimal BTC string to BigInt satoshis (ZERO floating-point error).
 * Rejects commas, scientific notation, signs, >8 fractional digits, or >21M BTC.
 */
export function parseBtcDecimalToSats(
  amountStr: string,
): { ok: true; sats: bigint } | { ok: false; code: string; error: string } {
  const match = /^([0-9]+)(?:\.([0-9]+))?$/.exec(amountStr);
  if (!match) {
    return {
      ok: false,
      code: "BIP21_INVALID_AMOUNT_SYNTAX",
      error: `Invalid BIP-21 decimal BTC amount '${amountStr}'`,
    };
  }
  const wholePart = match[1]!;
  const fracPart = match[2] ?? "";
  if (fracPart.length > 8) {
    return {
      ok: false,
      code: "BIP21_SUB_SATOSHI_PRECISION",
      error: `BIP-21 amount '${amountStr}' exceeds 8 decimal places (sub-satoshi precision)`,
    };
  }
  const paddedFrac = fracPart.padEnd(8, "0");
  const sats = BigInt(wholePart) * 100_000_000n + BigInt(paddedFrac);
  if (sats <= 0n) {
    return {
      ok: false,
      code: "BIP21_NON_POSITIVE_AMOUNT",
      error: `BIP-21 amount '${amountStr}' must be positive`,
    };
  }
  if (sats > MAX_SUPPLY_SATS) {
    return {
      ok: false,
      code: "BIP21_AMOUNT_OVERFLOW",
      error: `BIP-21 amount ${sats.toString()} sats exceeds 21,000,000 BTC`,
    };
  }
  return { ok: true, sats };
}

export function parseBip21Uri(
  rawUri: string,
  policy: Bip21Policy = {},
): Bip21ParseResult {
  const findings: SecurityFinding[] = [];
  const params: Record<string, string> = {};

  // Reject raw zero-width/BiDi or homoglyph obfuscation before parsing
  const rawScan = scanUntrustedPaymentText(rawUri, "bip21_uri");
  for (const f of rawScan.findings) {
    if (f.code === "UNICODE_ZERO_WIDTH_OR_BIDI" || f.code === "UNICODE_HOMOGLYPH_SPOOF") {
      findings.push(f);
    }
  }

  if (/\s/.test(rawUri) || rawUri.includes("#")) {
    findings.push({
      code: "BIP21_ILLEGAL_WHITESPACE_OR_FRAGMENT",
      severity: "CRITICAL",
      message: "BIP-21 URI must not contain raw whitespace or '#' URL fragments",
    });
    return {
      valid: false,
      allowed: false,
      raw: rawUri,
      params,
      findings,
      errorCode: "BIP21_ILLEGAL_WHITESPACE_OR_FRAGMENT",
      error: "Illegal whitespace or fragment in BIP-21 URI",
    };
  }

  const colonIdx = rawUri.indexOf(":");
  if (colonIdx === -1 || rawUri.slice(0, colonIdx).toLowerCase() !== "bitcoin") {
    return {
      valid: false,
      allowed: false,
      raw: rawUri,
      params,
      findings: [
        ...findings,
        {
          code: "BIP21_INVALID_SCHEME",
          severity: "CRITICAL",
          message: "URI must start with case-insensitive 'bitcoin:' scheme",
        },
      ],
      errorCode: "BIP21_INVALID_SCHEME",
      error: "Invalid BIP-21 scheme",
    };
  }

  const rest = rawUri.slice(colonIdx + 1);
  if (rest.startsWith("//")) {
    return {
      valid: false,
      allowed: false,
      raw: rawUri,
      params,
      findings: [
        ...findings,
        {
          code: "BIP21_ILLEGAL_AUTHORITY",
          severity: "CRITICAL",
          message: "BIP-21 forbids '//' authority slashes after 'bitcoin:'",
        },
      ],
      errorCode: "BIP21_ILLEGAL_AUTHORITY",
      error: "Illegal '//' in BIP-21 URI",
    };
  }

  const qIdx = rest.indexOf("?");
  const address = qIdx === -1 ? rest : rest.slice(0, qIdx);
  const queryString = qIdx === -1 ? "" : rest.slice(qIdx + 1);

  if (address.length === 0) {
    return {
      valid: false,
      allowed: false,
      raw: rawUri,
      params,
      findings: [
        ...findings,
        {
          code: "BIP21_EMPTY_ADDRESS",
          severity: "CRITICAL",
          message: "BIP-21 URI is missing an on-chain Bitcoin address",
        },
      ],
      errorCode: "BIP21_EMPTY_ADDRESS",
      error: "Missing Bitcoin address",
    };
  }

  // Validate address cryptographically (Bech32/Bech32m SegWit/Taproot or Base58Check)
  let addressKind: "SEGWIT" | "BASE58";
  let network: BitcoinNetwork;
  const lowerAddr = address.toLowerCase();
  if (lowerAddr.startsWith("bc1") || lowerAddr.startsWith("tb1") || lowerAddr.startsWith("bcrt1")) {
    const seg = validateSegWitAddress(address, {
      expectedNetwork: policy.expectedNetwork,
    });
    if (!seg.valid || !seg.network) {
      findings.push({
        code: seg.errorCode ?? "BIP21_INVALID_SEGWIT_ADDRESS",
        severity: "CRITICAL",
        field: "address",
        message: seg.error ?? "Invalid SegWit/Taproot address",
      });
      return {
        valid: false,
        allowed: false,
        raw: rawUri,
        address,
        params,
        findings,
        errorCode: seg.errorCode ?? "BIP21_INVALID_SEGWIT_ADDRESS",
        error: seg.error ?? "Invalid SegWit/Taproot address",
      };
    }
    addressKind = "SEGWIT";
    network = seg.network;
  } else {
    const b58 = validateBase58CheckAddress(address, policy.expectedNetwork);
    if (!b58.valid || !b58.network) {
      findings.push({
        code: b58.errorCode ?? "BIP21_INVALID_BASE58_ADDRESS",
        severity: "CRITICAL",
        field: "address",
        message: b58.error ?? "Invalid Base58Check address",
      });
      return {
        valid: false,
        allowed: false,
        raw: rawUri,
        address,
        params,
        findings,
        errorCode: b58.errorCode ?? "BIP21_INVALID_BASE58_ADDRESS",
        error: b58.error ?? "Invalid Base58Check address",
      };
    }
    addressKind = "BASE58";
    network = b58.network;
  }

  if (policy.expectedRecipientAddress) {
    findings.push(
      ...verifyNoDestinationSubstitution(policy.expectedRecipientAddress, address),
    );
  }

  // Strict query parsing: forbid duplicate parameters & unknown req-* mandatory keys
  const seenKeys = new Set<string>();
  if (queryString.length > 0) {
    const pairs = queryString.split("&");
    for (const pair of pairs) {
      if (pair.length === 0) {
        findings.push({
          code: "BIP21_EMPTY_QUERY_PAIR",
          severity: "HIGH",
          message: "Empty query segment in BIP-21 URI",
        });
        continue;
      }
      const eqIdx = pair.indexOf("=");
      if (eqIdx === -1) {
        findings.push({
          code: "BIP21_MALFORMED_QUERY_PARAM",
          severity: "HIGH",
          message: `Query parameter '${pair}' is missing '=' value separator`,
        });
        continue;
      }
      const rawKey = pair.slice(0, eqIdx);
      const rawVal = pair.slice(eqIdx + 1);
      let key: string;
      let val: string;
      try {
        key = decodeURIComponent(rawKey).toLowerCase();
        val = decodeURIComponent(rawVal);
      } catch {
        findings.push({
          code: "BIP21_INVALID_PERCENT_ENCODING",
          severity: "CRITICAL",
          message: `Malformed percent-encoding in parameter '${rawKey}'`,
        });
        continue;
      }

      if (seenKeys.has(key)) {
        findings.push({
          code: "BIP21_DUPLICATE_PARAM",
          severity: "CRITICAL",
          field: key,
          message: `Duplicate BIP-21 query parameter '${key}' (parameter-pollution attack)`,
        });
        continue;
      }
      seenKeys.add(key);

      if (key.startsWith("req-")) {
        findings.push({
          code: "BIP21_UNSUPPORTED_REQ_PARAM",
          severity: "CRITICAL",
          field: key,
          message: `Unsupported mandatory BIP-21 parameter '${key}' MUST fail per BIP-21 spec`,
        });
      }

      params[key] = val;
    }
  }

  let amountSats: bigint | null = null;
  if (params["amount"] !== undefined) {
    const parsedAmt = parseBtcDecimalToSats(params["amount"]!);
    if (!parsedAmt.ok) {
      findings.push({
        code: parsedAmt.code,
        severity: "CRITICAL",
        field: "amount",
        message: parsedAmt.error,
      });
    } else {
      amountSats = parsedAmt.sats;
      if (policy.maxAmountSats !== undefined && amountSats > policy.maxAmountSats) {
        findings.push({
          code: "BIP21_AMOUNT_EXCEEDS_CAP",
          severity: "CRITICAL",
          field: "amount",
          message: `BIP-21 amount ${amountSats.toString()} sats exceeds cap ${policy.maxAmountSats.toString()} sats`,
        });
      }
    }
  }

  const label = params["label"];
  const message = params["message"];
  const scanMemo = policy.scanMemoForInjection ?? true;
  if (scanMemo) {
    if (label) {
      findings.push(...scanUntrustedPaymentText(label, "bip21.label").findings);
    }
    if (message) {
      findings.push(...scanUntrustedPaymentText(message, "bip21.message").findings);
    }
  }

  const lightningRaw = params["lightning"];
  let lightningDecoded;
  if (lightningRaw !== undefined) {
    const lnDecision = evaluateBolt11Policy(lightningRaw, {
      expectedNetwork: policy.expectedNetwork ?? network,
      allowZeroAmount: policy.allowZeroAmountLightning ?? false,
      maxAmountMsat:
        policy.maxAmountSats !== undefined ? policy.maxAmountSats * 1000n : undefined,
      nowUnixSeconds: policy.nowUnixSeconds,
    });
    lightningDecoded = lnDecision.invoice;
    findings.push(...lnDecision.findings);

    if (scanMemo && lnDecision.invoice.description) {
      findings.push(
        ...scanUntrustedPaymentText(lnDecision.invoice.description, "bolt11.description")
          .findings,
      );
    }

    // Cross-layer amount consistency guard: on-chain amount vs embedded BOLT11 invoice
    if (
      amountSats !== null &&
      lnDecision.invoice.valid &&
      lnDecision.invoice.amountMsat !== null &&
      lnDecision.invoice.amountMsat !== undefined
    ) {
      const expectedMsat = amountSats * 1000n;
      if (lnDecision.invoice.amountMsat !== expectedMsat) {
        findings.push({
          code: "BIP21_LIGHTNING_AMOUNT_MISMATCH",
          severity: "CRITICAL",
          field: "lightning",
          message: `BIP-21 on-chain amount (${amountSats.toString()} sats) mismatches embedded BOLT11 invoice (${(lnDecision.invoice.amountMsat / 1000n).toString()} sats)`,
        });
      }
    }
  }

  const blocking = findings.filter(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH",
  );

  return {
    valid: blocking.every(
      (f) =>
        !f.code.startsWith("BIP21_INVALID_") &&
        f.code !== "BIP21_DUPLICATE_PARAM" &&
        f.code !== "BIP21_UNSUPPORTED_REQ_PARAM",
    ),
    allowed: blocking.length === 0,
    raw: rawUri,
    address,
    addressKind,
    network,
    amountSats,
    label,
    message,
    lightningRaw,
    lightningDecoded,
    params,
    findings,
  };
}
