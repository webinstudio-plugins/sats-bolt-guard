import {
  createHash,
  generateKeyPairSync,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "node:crypto";
import type { AuditChainEntry, AuditLogPayload } from "./types.js";

const GENESIS_PREV_HASH = "0".repeat(64);

function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringify(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

export class AuditChain {
  private readonly publicKey: KeyObject;
  private readonly privateKey: KeyObject;
  private readonly entries: AuditChainEntry[] = [];

  constructor(keyPair?: { publicKey: KeyObject; privateKey: KeyObject }) {
    if (keyPair) {
      this.publicKey = keyPair.publicKey;
      this.privateKey = keyPair.privateKey;
    } else {
      const generated = generateKeyPairSync("ed25519");
      this.publicKey = generated.publicKey;
      this.privateKey = generated.privateKey;
    }
  }

  get publicKeyPem(): string {
    return this.publicKey.export({ type: "spki", format: "pem" }).toString();
  }

  get length(): number {
    return this.entries.length;
  }

  getEntries(): readonly AuditChainEntry[] {
    return this.entries;
  }

  append(payload: AuditLogPayload): AuditChainEntry {
    const index = this.entries.length;
    const prevHash =
      index === 0 ? GENESIS_PREV_HASH : this.entries[index - 1]!.entryHash;
    const canonicalBody = canonicalStringify({ index, prevHash, payload });
    const entryHash = createHash("sha256").update(canonicalBody, "utf8").digest("hex");
    const sigBuf = edSign(null, Buffer.from(entryHash, "hex"), this.privateKey);

    const entry: AuditChainEntry = {
      index,
      prevHash,
      payload: { ...payload, reasons: [...payload.reasons] },
      entryHash,
      signatureBase64: sigBuf.toString("base64"),
    };
    this.entries.push(entry);
    return entry;
  }

  verifyChain(entriesToVerify: readonly AuditChainEntry[] = this.entries): {
    valid: boolean;
    checkedCount: number;
    error?: string;
  } {
    let expectedPrev = GENESIS_PREV_HASH;
    for (let i = 0; i < entriesToVerify.length; i++) {
      const entry = entriesToVerify[i]!;
      if (entry.index !== i) {
        return {
          valid: false,
          checkedCount: i,
          error: `Index discontinuity at position ${i} (got ${entry.index})`,
        };
      }
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          checkedCount: i,
          error: `Broken prevHash link at entry #${i}`,
        };
      }
      const canonicalBody = canonicalStringify({
        index: entry.index,
        prevHash: entry.prevHash,
        payload: entry.payload,
      });
      const expectedHash = createHash("sha256")
        .update(canonicalBody, "utf8")
        .digest("hex");
      if (entry.entryHash !== expectedHash) {
        return {
          valid: false,
          checkedCount: i,
          error: `SHA-256 entryHash mismatch at entry #${i} (payload tampered)`,
        };
      }
      const sigOk = edVerify(
        null,
        Buffer.from(entry.entryHash, "hex"),
        this.publicKey,
        Buffer.from(entry.signatureBase64, "base64"),
      );
      if (!sigOk) {
        return {
          valid: false,
          checkedCount: i,
          error: `Ed25519 signature verification failed at entry #${i}`,
        };
      }
      expectedPrev = entry.entryHash;
    }

    return { valid: true, checkedCount: entriesToVerify.length };
  }
}
