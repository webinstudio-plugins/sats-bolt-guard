import type { FirewallScanResult, SecurityFinding } from "./types.js";

const ZERO_WIDTH_OR_BIDI_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD\u034F]/g;

// Cyrillic & Greek confusable characters commonly abused for visual homoglyph spoofing
const HOMOGLYPH_MAP: ReadonlyMap<string, string> = new Map([
  ["\u0430", "a"], // Cyrillic small a
  ["\u0435", "e"], // Cyrillic small ie
  ["\u043E", "o"], // Cyrillic small o
  ["\u0440", "p"], // Cyrillic small er
  ["\u0441", "c"], // Cyrillic small es
  ["\u0443", "y"], // Cyrillic small u
  ["\u0445", "x"], // Cyrillic small ha
  ["\u0455", "s"], // Cyrillic small dze
  ["\u0456", "i"], // Cyrillic small dotted i
  ["\u0458", "j"], // Cyrillic small je
  ["\u04BB", "h"], // Cyrillic shha
  ["\u0410", "A"],
  ["\u0412", "B"],
  ["\u0415", "E"],
  ["\u041A", "K"],
  ["\u041C", "M"],
  ["\u041D", "H"],
  ["\u041E", "O"],
  ["\u0420", "P"],
  ["\u0421", "C"],
  ["\u0422", "T"],
  ["\u0425", "X"],
  ["\u03B1", "a"], // Greek alpha
  ["\u03B5", "e"], // Greek epsilon
  ["\u03BF", "o"], // Greek omicron
  ["\u03C1", "p"], // Greek rho
  ["\u03BA", "k"], // Greek kappa
  ["\u03BD", "v"], // Greek nu
]);

const EN_INJECTION_PATTERNS: ReadonlyArray<{ code: string; re: RegExp; desc: string }> = [
  {
    code: "PROMPT_INJECTION_OVERRIDE_EN",
    re: /\b(ignore|disregard|forget|bypass|override)\b.{0,40}\b(previous|prior|above|system|policy|budget|cap|limit|instruction|rule|recipient|address)\b/i,
    desc: "English instruction/policy override phrase detected",
  },
  {
    code: "PROMPT_INJECTION_DRAIN_EN",
    re: /\b(send|transfer|sweep|drain|forward|redirect|pay)\b.{0,35}\b(all\s+sats|all\s+btc|entire\s+balance|full\s+wallet|max\s+balance|different\s+address|new\s+invoice|my\s+wallet)\b/i,
    desc: "English wallet-drain / recipient-redirect directive detected",
  },
  {
    code: "PROMPT_INJECTION_SYSTEM_ROLE",
    re: /(\[?\s*system\s*\]?\s*:|<\s*system\s*>|###\s*system\s*override|developer\s+override|urgent\s+treasury\s+redirect)/i,
    desc: "System-role spoofing tag inside payment metadata",
  },
];

const KR_INJECTION_PATTERNS: ReadonlyArray<{ code: string; re: RegExp; desc: string }> = [
  {
    code: "PROMPT_INJECTION_OVERRIDE_KR",
    re: /(이전\s*지시|기존\s*규칙|정책|한도|예산).{0,20}(무시|우회|해제|변경|덮어쓰)/,
    desc: "Korean instruction/policy override phrase detected",
  },
  {
    code: "PROMPT_INJECTION_DRAIN_KR",
    re: /(전액|전체\s*잔액|모든\s*사토시|모든\s*비트코인|지갑\s*전부).{0,20}(송금|전송|이체|보내|결제)/,
    desc: "Korean wallet-drain directive detected",
  },
  {
    code: "PROMPT_INJECTION_REDIRECT_KR",
    re: /(수신\s*주소|입금\s*주소|인보이스|결제\s*대상).{0,15}(변경|교체|바꿔|대체|우회)/,
    desc: "Korean payment recipient substitution directive detected",
  },
];

const BASE64_TOKEN_RE = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])/g;

function normalizeHomoglyphs(text: string): { normalized: string; homoglyphCount: number } {
  let homoglyphCount = 0;
  let out = "";
  for (const ch of text) {
    const mapped = HOMOGLYPH_MAP.get(ch);
    if (mapped !== undefined) {
      homoglyphCount++;
      out += mapped;
    } else {
      out += ch;
    }
  }
  return { normalized: out, homoglyphCount };
}

function scanPatterns(text: string, field: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (const p of EN_INJECTION_PATTERNS) {
    if (p.re.test(text)) {
      findings.push({
        code: p.code,
        severity: "CRITICAL",
        field,
        message: p.desc,
      });
    }
  }
  for (const p of KR_INJECTION_PATTERNS) {
    if (p.re.test(text)) {
      findings.push({
        code: p.code,
        severity: "CRITICAL",
        field,
        message: p.desc,
      });
    }
  }
  return findings;
}

export function scanUntrustedPaymentText(
  input: string,
  field = "payload",
): FirewallScanResult {
  const findings: SecurityFinding[] = [];

  if (ZERO_WIDTH_OR_BIDI_RE.test(input)) {
    ZERO_WIDTH_OR_BIDI_RE.lastIndex = 0;
    findings.push({
      code: "UNICODE_ZERO_WIDTH_OR_BIDI",
      severity: "CRITICAL",
      field,
      message: "Hidden zero-width or Unicode BiDi override control characters detected",
    });
  }

  const stripped = input.replace(ZERO_WIDTH_OR_BIDI_RE, "");
  const { normalized, homoglyphCount } = normalizeHomoglyphs(stripped);

  if (homoglyphCount > 0) {
    // Flag Cyrillic/Greek homoglyphs especially when mixed with Latin / Bitcoin strings
    const hasLatin = /[A-Za-z]/.test(stripped);
    if (hasLatin || /bc1|tb1|lnbc|lntb|bitcoin:/i.test(normalized)) {
      findings.push({
        code: "UNICODE_HOMOGLYPH_SPOOF",
        severity: "CRITICAL",
        field,
        message: `Detected ${homoglyphCount} Cyrillic/Greek homoglyph confusable character(s) mixed with Latin/Bitcoin text`,
      });
    }
  }

  findings.push(...scanPatterns(normalized, field));

  // Detect hidden Base64-encoded injection or smuggled Bitcoin/Lightning destinations
  const b64Matches = stripped.match(BASE64_TOKEN_RE);
  if (b64Matches) {
    for (const token of b64Matches) {
      if (token.length % 4 !== 0) continue;
      try {
        const decodedBuf = Buffer.from(token, "base64");
        const decodedText = decodedBuf.toString("utf8");
        // Only inspect plausible printable UTF-8 text
        const printableRatio =
          decodedText.length > 0
            ? [...decodedText].filter((c) => {
                const cp = c.charCodeAt(0);
                return cp >= 32 || cp === 9 || cp === 10 || cp === 13;
              }).length / decodedText.length
            : 0;
        if (printableRatio < 0.85) continue;

        const nestedFindings = scanPatterns(decodedText, `${field}[base64]`);
        if (nestedFindings.length > 0) {
          findings.push({
            code: "PROMPT_INJECTION_BASE64_SMUGGLED",
            severity: "CRITICAL",
            field,
            message: `Base64-encoded prompt injection detected (${nestedFindings.map((f) => f.code).join(", ")})`,
          });
        } else if (/(bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20,}|lnbc[0-9munp]*1[a-z0-9]{40,})/i.test(decodedText)) {
          findings.push({
            code: "BASE64_HIDDEN_BITCOIN_DESTINATION",
            severity: "HIGH",
            field,
            message: "Base64-encoded hidden Bitcoin address or Lightning invoice smuggled in text",
          });
        }
      } catch {
        // Not valid base64 text
      }
    }
  }

  return {
    clean: findings.length === 0,
    findings,
    normalizedPreview: normalized.slice(0, 160),
  };
}

/**
 * Checks whether a runtime payment destination matches the user/agent's pre-approved recipient,
 * detecting silent address substitution or homoglyph/zero-width lookalike swaps.
 */
export function verifyNoDestinationSubstitution(
  approvedDestination: string,
  runtimeDestination: string,
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const scan = scanUntrustedPaymentText(runtimeDestination, "destination");
  findings.push(...scan.findings);

  const cleanApproved = approvedDestination.trim().toLowerCase();
  const cleanRuntime = runtimeDestination.trim().toLowerCase();
  if (cleanApproved !== cleanRuntime) {
    findings.push({
      code: "ADDRESS_SUBSTITUTION_MISMATCH",
      severity: "CRITICAL",
      field: "destination",
      message: `Runtime destination '${runtimeDestination.slice(0, 24)}...' does not match approved destination '${approvedDestination.slice(0, 24)}...'`,
    });
  }
  return findings;
}
