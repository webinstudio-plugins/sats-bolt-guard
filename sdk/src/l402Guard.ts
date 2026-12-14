import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { AuditChain } from "./auditChain.js";
import { buildTestBolt11Invoice, evaluateBolt11Policy } from "./bolt11.js";
import { scanUntrustedPaymentText } from "./firewall.js";
import type {
  BitcoinNetwork,
  L402Challenge,
  L402FirewallPolicy,
  L402MacaroonPayload,
  SecurityFinding,
} from "./types.js";

function computeMacaroonSignature(
  rootSecret: Buffer,
  identifier: string,
  paymentHashHex: string,
  caveats: readonly string[],
): string {
  let mac = createHmac("sha256", rootSecret)
    .update(`l402:v1:${identifier}:${paymentHashHex}`)
    .digest();
  for (const caveat of caveats) {
    mac = createHmac("sha256", mac).update(caveat, "utf8").digest();
  }
  return mac.toString("hex");
}

export function mintL402Macaroon(
  rootSecret: Buffer,
  paymentHashHex: string,
  caveats: string[],
  identifier = randomBytes(16).toString("hex"),
): string {
  const signatureHex = computeMacaroonSignature(
    rootSecret,
    identifier,
    paymentHashHex,
    caveats,
  );
  const payload: L402MacaroonPayload = {
    version: 1,
    identifier,
    paymentHashHex: paymentHashHex.toLowerCase(),
    caveats,
    signatureHex,
  };
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

export function decodeL402Macaroon(macaroonBase64: string): L402MacaroonPayload | null {
  try {
    const raw = Buffer.from(macaroonBase64, "base64").toString("utf8");
    const parsed = JSON.parse(raw) as Partial<L402MacaroonPayload>;
    if (
      parsed.version !== 1 ||
      typeof parsed.identifier !== "string" ||
      typeof parsed.paymentHashHex !== "string" ||
      !/^[0-9a-f]{64}$/i.test(parsed.paymentHashHex) ||
      !Array.isArray(parsed.caveats) ||
      typeof parsed.signatureHex !== "string" ||
      !/^[0-9a-f]{64}$/i.test(parsed.signatureHex)
    ) {
      return null;
    }
    return {
      version: parsed.version,
      identifier: parsed.identifier,
      paymentHashHex: parsed.paymentHashHex.toLowerCase(),
      caveats: parsed.caveats.map(String),
      signatureHex: parsed.signatureHex.toLowerCase(),
    };
  } catch {
    return null;
  }
}

export function parseL402AuthenticateHeader(headerValue: string): L402Challenge | null {
  const trimmed = headerValue.trim();
  const schemeMatch = /^(L402|LSAT)\s+(.+)$/i.exec(trimmed);
  if (!schemeMatch) return null;
  const scheme = schemeMatch[1]!.toUpperCase() as "L402" | "LSAT";
  const rest = schemeMatch[2]!;

  const macMatch = /(?:macaroon|token)="([^"]+)"/i.exec(rest);
  const invMatch = /invoice="([^"]+)"/i.exec(rest);
  if (!macMatch || !invMatch) return null;

  return {
    scheme,
    macaroonBase64: macMatch[1]!,
    invoiceRaw: invMatch[1]!,
  };
}

export function formatL402AuthorizationHeader(
  macaroonBase64: string,
  preimageHex: string,
): string {
  return `L402 ${macaroonBase64}:${preimageHex.toLowerCase()}`;
}

export interface L402ClientGuardDecision {
  allowed: boolean;
  httpEquivalentStatus: 200 | 403;
  challenge?: L402Challenge;
  amountSats?: bigint;
  paymentHashHex?: string;
  findings: SecurityFinding[];
  reasons: string[];
}

export class L402ClientFirewall {
  private readonly spendLedger: Array<{ timestamp: number; sats: bigint }> = [];

  constructor(
    private readonly policy: L402FirewallPolicy,
    public readonly auditChain: AuditChain = new AuditChain(),
  ) {}

  getRollingSpendSats(nowUnixSeconds: number): bigint {
    const cutoff = nowUnixSeconds - this.policy.rollingWindowSeconds;
    let total = 0n;
    for (const item of this.spendLedger) {
      if (item.timestamp >= cutoff) {
        total += item.sats;
      }
    }
    return total;
  }

  evaluateChallenge(params: {
    host: string;
    wwwAuthenticateHeader: string;
    actor?: string;
    nowUnixSeconds?: number;
  }): L402ClientGuardDecision {
    const now = params.nowUnixSeconds ?? this.policy.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
    const actor = params.actor ?? "autonomous-agent";
    const findings: SecurityFinding[] = [];

    if (this.policy.allowedHosts && this.policy.allowedHosts.length > 0) {
      const normalizedHost = params.host.toLowerCase();
      const allowed = this.policy.allowedHosts.some(
        (h) => h.toLowerCase() === normalizedHost,
      );
      if (!allowed) {
        findings.push({
          code: "L402_HOST_NOT_ALLOWED",
          severity: "CRITICAL",
          field: "host",
          message: `Target host '${params.host}' is not in L402 allowedHosts policy`,
        });
      }
    }

    const challenge = parseL402AuthenticateHeader(params.wwwAuthenticateHeader);
    if (!challenge) {
      findings.push({
        code: "L402_MALFORMED_CHALLENGE_HEADER",
        severity: "CRITICAL",
        field: "WWW-Authenticate",
        message: "Unable to parse WWW-Authenticate L402/LSAT macaroon & invoice",
      });
      const reasons = findings.map((f) => `${f.code}: ${f.message}`);
      this.auditChain.append({
        action: "L402_CHALLENGE_EVAL",
        decision: "BLOCK",
        actor,
        target: params.host,
        reasons,
        timestampIso: new Date(now * 1000).toISOString(),
      });
      return {
        allowed: false,
        httpEquivalentStatus: 403,
        findings,
        reasons,
      };
    }

    // Decode & verify BOLT11 invoice against spend cap, expiry, network, and route hints
    const boltDecision = evaluateBolt11Policy(challenge.invoiceRaw, {
      expectedNetwork: this.policy.expectedNetwork,
      allowZeroAmount: this.policy.allowZeroAmount ?? false,
      maxAmountMsat: this.policy.maxPerRequestSats * 1000n,
      nowUnixSeconds: now,
      maxRouteHintBaseFeeMsat: this.policy.maxRouteHintBaseFeeMsat,
      maxRouteHintProportionalPpm: this.policy.maxRouteHintProportionalPpm,
    });
    findings.push(...boltDecision.findings);

    // Scan invoice description for EN/KR/Base64 prompt-injection or homoglyph attacks
    if (boltDecision.invoice.description) {
      findings.push(
        ...scanUntrustedPaymentText(boltDecision.invoice.description, "l402.invoice.d")
          .findings,
      );
    }

    // Verify macaroon structural payment_hash binding matches invoice payment_hash (prevents invoice swap!)
    const mac = decodeL402Macaroon(challenge.macaroonBase64);
    if (!mac) {
      findings.push({
        code: "L402_MALFORMED_MACAROON",
        severity: "CRITICAL",
        field: "macaroon",
        message: "L402 macaroon failed strict structural decoding",
      });
    } else if (
      boltDecision.invoice.paymentHashHex &&
      mac.paymentHashHex !== boltDecision.invoice.paymentHashHex.toLowerCase()
    ) {
      findings.push({
        code: "L402_MACAROON_INVOICE_HASH_MISMATCH",
        severity: "CRITICAL",
        field: "macaroon",
        message: "Macaroon payment_hash does not match BOLT11 invoice payment_hash (invoice-swap attack)",
      });
    }

    // Rolling budget cap enforcement
    const reqSats = boltDecision.invoice.amountSats ?? 0n;
    const spentSoFar = this.getRollingSpendSats(now);
    if (spentSoFar + reqSats > this.policy.maxRollingWindowSats) {
      findings.push({
        code: "L402_ROLLING_BUDGET_EXCEEDED",
        severity: "CRITICAL",
        field: "budget",
        message: `Cumulative spend ${(spentSoFar + reqSats).toString()} sats would exceed rolling cap ${this.policy.maxRollingWindowSats.toString()} sats`,
      });
    }

    const blocking = findings.filter(
      (f) => f.severity === "CRITICAL" || f.severity === "HIGH",
    );
    const allowed = blocking.length === 0;
    const reasons = allowed
      ? ["POLICY_COMPLIANT"]
      : blocking.map((f) => `${f.code}: ${f.message}`);

    if (allowed && reqSats > 0n) {
      this.spendLedger.push({ timestamp: now, sats: reqSats });
    }

    this.auditChain.append({
      action: "L402_CHALLENGE_EVAL",
      decision: allowed ? "ALLOW" : "BLOCK",
      actor,
      target: params.host,
      amountSats: reqSats.toString(),
      paymentHashHex: boltDecision.invoice.paymentHashHex,
      reasons,
      timestampIso: new Date(now * 1000).toISOString(),
    });

    return {
      allowed,
      httpEquivalentStatus: allowed ? 200 : 403,
      challenge,
      amountSats: reqSats,
      paymentHashHex: boltDecision.invoice.paymentHashHex,
      findings,
      reasons,
    };
  }
}

export interface L402ServerMiddlewareOptions {
  rootSecret: Buffer;
  network?: BitcoinNetwork;
  priceSats: bigint;
  invoiceExpirySeconds?: number;
  description?: string;
  auditChain?: AuditChain;
  nowProvider?: () => number;
}

export interface L402IssuedChallenge {
  macaroonBase64: string;
  invoice: string;
  paymentHashHex: string;
  preimageHex: string;
}

/**
 * Zero-dependency Node.js HTTP L402 gatekeeper (`402 Payment Required` -> `200 OK` / `403 Forbidden`)
 * verifying HMAC-SHA256 chained macaroons, caveats, SHA-256(preimage) === payment_hash, and replay prevention.
 */
export class L402ServerGuard {
  private readonly spentHashes = new Set<string>();
  public readonly auditChain: AuditChain;
  private readonly issuedPreimages = new Map<string, string>();

  constructor(private readonly options: L402ServerMiddlewareOptions) {
    this.auditChain = options.auditChain ?? new AuditChain();
  }

  private now(): number {
    return this.options.nowProvider
      ? this.options.nowProvider()
      : Math.floor(Date.now() / 1000);
  }

  issueChallenge(path: string, override?: { amountPart?: string; description?: string }): L402IssuedChallenge {
    const preimage = randomBytes(32);
    const preimageHex = preimage.toString("hex");
    const paymentHashHex = createHash("sha256").update(preimage).digest("hex");
    const now = this.now();
    const expiry = this.options.invoiceExpirySeconds ?? 300;
    const caveats = [
      `expires_at=${now + expiry}`,
      `path_prefix=${path}`,
      `max_sats=${this.options.priceSats.toString()}`,
    ];
    const macaroonBase64 = mintL402Macaroon(
      this.options.rootSecret,
      paymentHashHex,
      caveats,
    );
    const amountPart =
      override?.amountPart !== undefined
        ? override.amountPart
        : `${(this.options.priceSats * 10n).toString()}n`; // 1 sat = 10n BTC
    const invoice = buildTestBolt11Invoice({
      network: this.options.network ?? "mainnet",
      amountPart,
      timestamp: now,
      paymentHashHex,
      description: override?.description ?? this.options.description ?? `L402 access for ${path}`,
      expirySeconds: expiry,
    });
    this.issuedPreimages.set(paymentHashHex, preimageHex);
    return { macaroonBase64, invoice, paymentHashHex, preimageHex };
  }

  /** Test helper to simulate Lightning settlement returning the genuine preimage for a minted hash */
  settleTestInvoice(paymentHashHex: string): string | undefined {
    return this.issuedPreimages.get(paymentHashHex.toLowerCase());
  }

  verifyAuthorizationHeader(
    authHeader: string,
    requestPath: string,
  ): { ok: boolean; status: 200 | 403; reason: string; paymentHashHex?: string } {
    const match = /^(?:L402|LSAT)\s+([A-Za-z0-9+/=]+):([0-9a-fA-F]{64})$/.exec(
      authHeader.trim(),
    );
    if (!match) {
      return { ok: false, status: 403, reason: "L402_MALFORMED_AUTH_HEADER" };
    }

    const macaroonBase64 = match[1]!;
    const preimageHex = match[2]!.toLowerCase();
    const mac = decodeL402Macaroon(macaroonBase64);
    if (!mac) {
      return { ok: false, status: 403, reason: "L402_INVALID_MACAROON_FORMAT" };
    }

    // Constant-time HMAC macaroon signature verification
    const expectedSig = computeMacaroonSignature(
      this.options.rootSecret,
      mac.identifier,
      mac.paymentHashHex,
      mac.caveats,
    );
    const sigMatch = timingSafeEqual(
      Buffer.from(mac.signatureHex, "hex"),
      Buffer.from(expectedSig, "hex"),
    );
    if (!sigMatch) {
      return { ok: false, status: 403, reason: "L402_INVALID_MACAROON_SIGNATURE" };
    }

    // Verify caveats
    const now = this.now();
    for (const c of mac.caveats) {
      if (c.startsWith("expires_at=")) {
        const exp = Number(c.slice("expires_at=".length));
        if (!Number.isFinite(exp) || now > exp) {
          return { ok: false, status: 403, reason: "L402_MACAROON_EXPIRED" };
        }
      } else if (c.startsWith("path_prefix=")) {
        const prefix = c.slice("path_prefix=".length);
        if (!requestPath.startsWith(prefix)) {
          return { ok: false, status: 403, reason: "L402_PATH_CAVEAT_MISMATCH" };
        }
      }
    }

    // Cryptographic proof of Lightning payment: SHA-256(preimage) === bound paymentHashHex
    const computedHash = createHash("sha256")
      .update(Buffer.from(preimageHex, "hex"))
      .digest("hex");
    const hashMatch = timingSafeEqual(
      Buffer.from(computedHash, "hex"),
      Buffer.from(mac.paymentHashHex, "hex"),
    );
    if (!hashMatch) {
      return { ok: false, status: 403, reason: "L402_PREIMAGE_HASH_MISMATCH" };
    }

    if (this.spentHashes.has(mac.paymentHashHex)) {
      return { ok: false, status: 403, reason: "L402_REPLAYED_PAYMENT_HASH" };
    }
    this.spentHashes.add(mac.paymentHashHex);

    this.auditChain.append({
      action: "L402_SERVER_VERIFY",
      decision: "ALLOW",
      actor: "l402-server",
      target: requestPath,
      amountSats: this.options.priceSats.toString(),
      paymentHashHex: mac.paymentHashHex,
      reasons: ["PREIMAGE_VERIFIED"],
      timestampIso: new Date(now * 1000).toISOString(),
    });

    return {
      ok: true,
      status: 200,
      reason: "VERIFIED",
      paymentHashHex: mac.paymentHashHex,
    };
  }

  handleRequest(
    req: IncomingMessage,
    res: ServerResponse,
    onAuthorized: (req: IncomingMessage, res: ServerResponse, paymentHashHex: string) => void,
    challengeOverride?: { amountPart?: string; description?: string },
  ): void {
    const reqPath = req.url ?? "/";
    const authHeader = req.headers.authorization;
    const now = this.now();

    if (!authHeader) {
      const issued = this.issueChallenge(reqPath, challengeOverride);
      res.statusCode = 402;
      res.setHeader(
        "WWW-Authenticate",
        `L402 macaroon="${issued.macaroonBase64}", invoice="${issued.invoice}"`,
      );
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          error: "Payment Required",
          protocol: "L402",
          paymentHashHex: issued.paymentHashHex,
        }),
      );
      return;
    }

    const result = this.verifyAuthorizationHeader(authHeader, reqPath);
    if (!result.ok || !result.paymentHashHex) {
      this.auditChain.append({
        action: "L402_SERVER_VERIFY",
        decision: "BLOCK",
        actor: "l402-server",
        target: reqPath,
        reasons: [result.reason],
        timestampIso: new Date(now * 1000).toISOString(),
      });
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: "Forbidden", reason: result.reason }));
      return;
    }

    onAuthorized(req, res, result.paymentHashHex);
  }
}
