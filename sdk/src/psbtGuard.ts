import {
  encodeBase58Check,
  encodeSegWitAddress,
  networkToHrp,
} from "./bech32.js";
import type {
  BitcoinNetwork,
  OutputScriptType,
  PsbtGuardPolicy,
  PsbtGuardResult,
  PsbtParsedInput,
  PsbtParsedOutput,
  SecurityFinding,
} from "./types.js";

export const PSBT_MAGIC = Uint8Array.from([0x70, 0x73, 0x62, 0x74, 0xff]);

export const SIGHASH_DEFAULT = 0x00;
export const SIGHASH_ALL = 0x01;
export const SIGHASH_NONE = 0x02;
export const SIGHASH_SINGLE = 0x03;
export const SIGHASH_ANYONECANPAY = 0x80;

class ByteReader {
  private offset = 0;

  constructor(private readonly buf: Uint8Array) {}

  get position(): number {
    return this.offset;
  }

  get remaining(): number {
    return this.buf.length - this.offset;
  }

  readU8(): number {
    if (this.remaining < 1) throw new Error("Unexpected EOF reading uint8");
    return this.buf[this.offset++]!;
  }

  readU16LE(): number {
    if (this.remaining < 2) throw new Error("Unexpected EOF reading uint16");
    const v = this.buf[this.offset]! | (this.buf[this.offset + 1]! << 8);
    this.offset += 2;
    return v >>> 0;
  }

  readU32LE(): number {
    if (this.remaining < 4) throw new Error("Unexpected EOF reading uint32");
    const v =
      (this.buf[this.offset]! |
        (this.buf[this.offset + 1]! << 8) |
        (this.buf[this.offset + 2]! << 16) |
        (this.buf[this.offset + 3]! << 24)) >>>
      0;
    this.offset += 4;
    return v;
  }

  readU64LE(): bigint {
    if (this.remaining < 8) throw new Error("Unexpected EOF reading uint64");
    const lo = BigInt(this.readU32LE());
    const hi = BigInt(this.readU32LE());
    return (hi << 32n) | lo;
  }

  readBytes(len: number): Uint8Array {
    if (len < 0 || this.remaining < len) {
      throw new Error(`Unexpected EOF reading ${len} bytes (remaining=${this.remaining})`);
    }
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  readCompactSize(): number {
    const first = this.readU8();
    if (first < 0xfd) return first;
    if (first === 0xfd) {
      const v = this.readU16LE();
      if (v < 0xfd) throw new Error("Non-minimal CompactSize (0xfd)");
      return v;
    }
    if (first === 0xfe) {
      const v = this.readU32LE();
      if (v < 0x10000) throw new Error("Non-minimal CompactSize (0xfe)");
      return v;
    }
    const v = this.readU64LE();
    if (v < 0x100000000n) throw new Error("Non-minimal CompactSize (0xff)");
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("CompactSize exceeds JS safe integer bounds");
    }
    return Number(v);
  }
}

export function writeCompactSize(n: number): Uint8Array {
  if (n < 0xfd) return Uint8Array.from([n]);
  if (n <= 0xffff) {
    return Uint8Array.from([0xfd, n & 0xff, (n >>> 8) & 0xff]);
  }
  const out = new Uint8Array(5);
  out[0] = 0xfe;
  new DataView(out.buffer).setUint32(1, n, true);
  return out;
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  const view = new DataView(b.buffer);
  view.setUint32(0, Number(v & 0xffffffffn), true);
  view.setUint32(4, Number((v >> 32n) & 0xffffffffn), true);
  return b;
}

function classifyScriptPubKey(
  script: Uint8Array,
  network: BitcoinNetwork,
): { scriptType: OutputScriptType; address?: string; opReturnDataHex?: string } {
  const hrp = networkToHrp(network);
  // P2WPKH: OP_0 PUSH20 <20 bytes>
  if (script.length === 22 && script[0] === 0x00 && script[1] === 0x14) {
    return {
      scriptType: "P2WPKH",
      address: encodeSegWitAddress(hrp, 0, script.subarray(2, 22)),
    };
  }
  // P2WSH: OP_0 PUSH32 <32 bytes>
  if (script.length === 34 && script[0] === 0x00 && script[1] === 0x20) {
    return {
      scriptType: "P2WSH",
      address: encodeSegWitAddress(hrp, 0, script.subarray(2, 34)),
    };
  }
  // P2TR (Taproot): OP_1 PUSH32 <32 bytes>
  if (script.length === 34 && script[0] === 0x51 && script[1] === 0x20) {
    return {
      scriptType: "P2TR",
      address: encodeSegWitAddress(hrp, 1, script.subarray(2, 34)),
    };
  }
  // P2PKH: OP_DUP OP_HASH160 PUSH20 <20> OP_EQUALVERIFY OP_CHECKSIG
  if (
    script.length === 25 &&
    script[0] === 0x76 &&
    script[1] === 0xa9 &&
    script[2] === 0x14 &&
    script[23] === 0x88 &&
    script[24] === 0xac
  ) {
    return {
      scriptType: "P2PKH",
      address: encodeBase58Check(network === "mainnet" ? 0x00 : 0x6f, script.subarray(3, 23)),
    };
  }
  // P2SH: OP_HASH160 PUSH20 <20> OP_EQUAL
  if (script.length === 23 && script[0] === 0xa9 && script[1] === 0x14 && script[22] === 0x87) {
    return {
      scriptType: "P2SH",
      address: encodeBase58Check(network === "mainnet" ? 0x05 : 0xc4, script.subarray(2, 22)),
    };
  }
  // OP_RETURN
  if (script.length >= 1 && script[0] === 0x6a) {
    return {
      scriptType: "OP_RETURN",
      opReturnDataHex: Buffer.from(script.subarray(1)).toString("hex"),
    };
  }
  return { scriptType: "UNKNOWN" };
}

interface RawTxParsed {
  version: number;
  inputs: Array<{ prevTxidHex: string; prevVout: number; scriptSigLen: number; sequence: number }>;
  outputs: Array<{ valueSats: bigint; scriptPubKey: Uint8Array }>;
  locktime: number;
  hasWitness: boolean;
}

function parseRawBitcoinTx(bytes: Uint8Array, allowWitness: boolean): RawTxParsed {
  const reader = new ByteReader(bytes);
  const version = reader.readU32LE();
  let hasWitness = false;
  let vinCount = reader.readCompactSize();

  if (vinCount === 0) {
    const flag = reader.readU8();
    if (flag !== 0x01) {
      throw new Error(`Invalid transaction marker/flag 0x00 0x${flag.toString(16)}`);
    }
    if (!allowWitness) {
      throw new Error("BIP-174 forbids witness serialization inside PSBT_GLOBAL_UNSIGNED_TX");
    }
    hasWitness = true;
    vinCount = reader.readCompactSize();
  }

  const inputs: RawTxParsed["inputs"] = [];
  for (let i = 0; i < vinCount; i++) {
    const txidLE = reader.readBytes(32);
    const prevTxidHex = Buffer.from(Uint8Array.from(txidLE).reverse()).toString("hex");
    const prevVout = reader.readU32LE();
    const scriptSigLen = reader.readCompactSize();
    reader.readBytes(scriptSigLen);
    const sequence = reader.readU32LE();
    inputs.push({ prevTxidHex, prevVout, scriptSigLen, sequence });
  }

  const voutCount = reader.readCompactSize();
  const outputs: RawTxParsed["outputs"] = [];
  for (let i = 0; i < voutCount; i++) {
    const valueSats = reader.readU64LE();
    const scriptLen = reader.readCompactSize();
    const scriptPubKey = reader.readBytes(scriptLen);
    outputs.push({ valueSats, scriptPubKey });
  }

  if (hasWitness) {
    for (let i = 0; i < vinCount; i++) {
      const stackCount = reader.readCompactSize();
      for (let s = 0; s < stackCount; s++) {
        const itemLen = reader.readCompactSize();
        reader.readBytes(itemLen);
      }
    }
  }

  const locktime = reader.readU32LE();
  if (reader.remaining !== 0) {
    throw new Error(`Trailing ${reader.remaining} bytes inside Bitcoin transaction`);
  }

  return { version, inputs, outputs, locktime, hasWitness };
}

function readKeyValueMap(reader: ByteReader): Map<string, { key: Uint8Array; value: Uint8Array }> {
  const map = new Map<string, { key: Uint8Array; value: Uint8Array }>();
  while (true) {
    const keyLen = reader.readCompactSize();
    if (keyLen === 0) break;
    const key = reader.readBytes(keyLen);
    const valLen = reader.readCompactSize();
    const value = reader.readBytes(valLen);
    const keyHex = Buffer.from(key).toString("hex");
    if (map.has(keyHex)) {
      throw new Error(`Duplicate PSBT map key 0x${keyHex} (forbidden by BIP-174)`);
    }
    map.set(keyHex, { key, value });
  }
  return map;
}

function decodePsbtBytes(input: Uint8Array | string): Uint8Array {
  if (input instanceof Uint8Array) return input;
  const trimmed = input.trim();
  if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0 && trimmed.startsWith("70736274ff")) {
    return Uint8Array.from(Buffer.from(trimmed, "hex"));
  }
  return Uint8Array.from(Buffer.from(trimmed, "base64"));
}

function isDangerousSighash(sighash: number): boolean {
  const base = sighash & 0x1f;
  const anyoneCanPay = (sighash & SIGHASH_ANYONECANPAY) !== 0;
  if (anyoneCanPay) return true;
  if (sighash === SIGHASH_DEFAULT) return false;
  return base !== SIGHASH_ALL;
}

function describeSighash(sighash: number): string {
  if (sighash === SIGHASH_DEFAULT) return "SIGHASH_DEFAULT";
  const base = sighash & 0x1f;
  const acp = (sighash & SIGHASH_ANYONECANPAY) !== 0 ? "|ANYONECANPAY" : "";
  const baseName =
    base === SIGHASH_ALL
      ? "SIGHASH_ALL"
      : base === SIGHASH_NONE
        ? "SIGHASH_NONE"
        : base === SIGHASH_SINGLE
          ? "SIGHASH_SINGLE"
          : `SIGHASH_UNKNOWN(0x${sighash.toString(16)})`;
  return `${baseName}${acp}`;
}

export function inspectPsbt(
  psbtInput: Uint8Array | string,
  policy: PsbtGuardPolicy,
): PsbtGuardResult {
  const findings: SecurityFinding[] = [];
  const network = policy.network ?? "mainnet";

  let bytes: Uint8Array;
  try {
    bytes = decodePsbtBytes(psbtInput);
  } catch (err) {
    return {
      valid: false,
      allowed: false,
      inputs: [],
      outputs: [],
      findings: [
        {
          code: "PSBT_DECODE_ERROR",
          severity: "CRITICAL",
          message: err instanceof Error ? err.message : "Failed to decode PSBT bytes",
        },
      ],
      errorCode: "PSBT_DECODE_ERROR",
      error: "Failed to decode PSBT input",
    };
  }

  if (bytes.length < 5) {
    return {
      valid: false,
      allowed: false,
      inputs: [],
      outputs: [],
      findings: [
        {
          code: "PSBT_BAD_MAGIC",
          severity: "CRITICAL",
          message: "PSBT shorter than 5-byte magic header (0x70736274ff)",
        },
      ],
      errorCode: "PSBT_BAD_MAGIC",
      error: "PSBT shorter than magic header",
    };
  }

  for (let i = 0; i < 5; i++) {
    if (bytes[i] !== PSBT_MAGIC[i]) {
      return {
        valid: false,
        allowed: false,
        inputs: [],
        outputs: [],
        findings: [
          {
            code: "PSBT_BAD_MAGIC",
            severity: "CRITICAL",
            message: `Invalid PSBT magic header (expected 70736274ff, got ${Buffer.from(bytes.subarray(0, 5)).toString("hex")})`,
          },
        ],
        errorCode: "PSBT_BAD_MAGIC",
        error: "Invalid PSBT magic bytes",
      };
    }
  }

  const reader = new ByteReader(bytes.subarray(5));

  let globalMap: Map<string, { key: Uint8Array; value: Uint8Array }>;
  try {
    globalMap = readKeyValueMap(reader);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Malformed PSBT global map";
    return {
      valid: false,
      allowed: false,
      inputs: [],
      outputs: [],
      findings: [{ code: "PSBT_MALFORMED_GLOBAL_MAP", severity: "CRITICAL", message: msg }],
      errorCode: "PSBT_MALFORMED_GLOBAL_MAP",
      error: msg,
    };
  }

  const unsignedTxEntry = globalMap.get("00");
  if (!unsignedTxEntry) {
    return {
      valid: false,
      allowed: false,
      inputs: [],
      outputs: [],
      findings: [
        {
          code: "PSBT_MISSING_UNSIGNED_TX",
          severity: "CRITICAL",
          message: "Missing mandatory PSBT_GLOBAL_UNSIGNED_TX (key 0x00)",
        },
      ],
      errorCode: "PSBT_MISSING_UNSIGNED_TX",
      error: "Missing PSBT_GLOBAL_UNSIGNED_TX",
    };
  }

  let rawTx: RawTxParsed;
  try {
    rawTx = parseRawBitcoinTx(unsignedTxEntry.value, false);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid unsigned transaction";
    return {
      valid: false,
      allowed: false,
      inputs: [],
      outputs: [],
      findings: [{ code: "PSBT_INVALID_UNSIGNED_TX", severity: "CRITICAL", message: msg }],
      errorCode: "PSBT_INVALID_UNSIGNED_TX",
      error: msg,
    };
  }

  for (let i = 0; i < rawTx.inputs.length; i++) {
    if (rawTx.inputs[i]!.scriptSigLen !== 0) {
      return {
        valid: false,
        allowed: false,
        inputs: [],
        outputs: [],
        findings: [
          {
            code: "PSBT_NONEMPTY_SCRIPTSIG",
            severity: "CRITICAL",
            message: `Unsigned tx input #${i} has non-empty scriptSig (forbidden by BIP-174)`,
          },
        ],
        errorCode: "PSBT_NONEMPTY_SCRIPTSIG",
        error: `Input #${i} has non-empty scriptSig`,
      };
    }
  }

  const parsedInputs: PsbtParsedInput[] = [];
  for (let i = 0; i < rawTx.inputs.length; i++) {
    let inMap: Map<string, { key: Uint8Array; value: Uint8Array }>;
    try {
      inMap = readKeyValueMap(reader);
    } catch (err) {
      const msg = err instanceof Error ? err.message : `Malformed input map #${i}`;
      return {
        valid: false,
        allowed: false,
        inputs: parsedInputs,
        outputs: [],
        findings: [{ code: "PSBT_MALFORMED_INPUT_MAP", severity: "CRITICAL", message: msg }],
        errorCode: "PSBT_MALFORMED_INPUT_MAP",
        error: msg,
      };
    }

    const txIn = rawTx.inputs[i]!;
    let hasWitnessUtxo = false;
    let hasNonWitnessUtxo = false;
    let utxoValueSats: bigint | undefined;
    let utxoScriptPubKeyHex: string | undefined;
    let sighashType: number | undefined;
    const partialSigSighashTypes: number[] = [];

    for (const { key, value } of inMap.values()) {
      const keyType = key[0]!;
      if (keyType === 0x01 && key.length === 1) {
        // PSBT_IN_WITNESS_UTXO
        const wReader = new ByteReader(value);
        utxoValueSats = wReader.readU64LE();
        const sLen = wReader.readCompactSize();
        const script = wReader.readBytes(sLen);
        utxoScriptPubKeyHex = Buffer.from(script).toString("hex");
        hasWitnessUtxo = true;
      } else if (keyType === 0x00 && key.length === 1) {
        // PSBT_IN_NON_WITNESS_UTXO
        try {
          const prevTx = parseRawBitcoinTx(value, true);
          const prevOut = prevTx.outputs[txIn.prevVout];
          if (prevOut) {
            if (utxoValueSats === undefined) {
              utxoValueSats = prevOut.valueSats;
              utxoScriptPubKeyHex = Buffer.from(prevOut.scriptPubKey).toString("hex");
            }
            hasNonWitnessUtxo = true;
          }
        } catch {
          findings.push({
            code: "PSBT_INVALID_NON_WITNESS_UTXO",
            severity: "HIGH",
            field: `input[${i}]`,
            message: `Input #${i} has unparseable NON_WITNESS_UTXO`,
          });
        }
      } else if (keyType === 0x03 && key.length === 1) {
        // PSBT_IN_SIGHASH_TYPE
        if (value.length !== 4) {
          findings.push({
            code: "PSBT_INVALID_SIGHASH_FIELD",
            severity: "CRITICAL",
            field: `input[${i}]`,
            message: `Input #${i} SIGHASH_TYPE must be 4 bytes, got ${value.length}`,
          });
        } else {
          sighashType = new ByteReader(value).readU32LE();
        }
      } else if (keyType === 0x02 && value.length > 0) {
        // PSBT_IN_PARTIAL_SIG: last byte is sighash flag
        partialSigSighashTypes.push(value[value.length - 1]!);
      } else if (keyType === 0x13 && value.length === 65) {
        // PSBT_IN_TAP_KEY_SIG: 65-byte schnorr sig has explicit sighash byte at [64]
        partialSigSighashTypes.push(value[64]!);
      }
    }

    parsedInputs.push({
      index: i,
      prevTxidHex: txIn.prevTxidHex,
      prevVout: txIn.prevVout,
      sequence: txIn.sequence,
      hasWitnessUtxo,
      hasNonWitnessUtxo,
      utxoValueSats,
      utxoScriptPubKeyHex,
      sighashType,
      partialSigSighashTypes,
    });
  }

  for (let i = 0; i < rawTx.outputs.length; i++) {
    try {
      readKeyValueMap(reader);
    } catch (err) {
      const msg = err instanceof Error ? err.message : `Malformed output map #${i}`;
      return {
        valid: false,
        allowed: false,
        inputs: parsedInputs,
        outputs: [],
        findings: [{ code: "PSBT_MALFORMED_OUTPUT_MAP", severity: "CRITICAL", message: msg }],
        errorCode: "PSBT_MALFORMED_OUTPUT_MAP",
        error: msg,
      };
    }
  }

  if (reader.remaining !== 0) {
    return {
      valid: false,
      allowed: false,
      inputs: parsedInputs,
      outputs: [],
      findings: [
        {
          code: "PSBT_TRAILING_BYTES",
          severity: "HIGH",
          message: `Unexpected ${reader.remaining} trailing bytes after PSBT output maps`,
        },
      ],
      errorCode: "PSBT_TRAILING_BYTES",
      error: "Unexpected trailing bytes in PSBT",
    };
  }

  const parsedOutputs: PsbtParsedOutput[] = rawTx.outputs.map((o, idx) => {
    const classified = classifyScriptPubKey(o.scriptPubKey, network);
    return {
      index: idx,
      valueSats: o.valueSats,
      scriptPubKeyHex: Buffer.from(o.scriptPubKey).toString("hex"),
      scriptType: classified.scriptType,
      address: classified.address,
      opReturnDataHex: classified.opReturnDataHex,
    };
  });

  // Security Policy Enforcement
  let allInputsHaveValue = parsedInputs.length > 0;
  let totalInputSats = 0n;

  for (const inp of parsedInputs) {
    if (policy.requireWitnessUtxo && !inp.hasWitnessUtxo) {
      findings.push({
        code: "PSBT_MISSING_WITNESS_UTXO",
        severity: "CRITICAL",
        field: `input[${inp.index}]`,
        message: `Input #${inp.index} lacks WITNESS_UTXO (required to verify SegWit/Taproot fee safely)`,
      });
    } else if (!inp.hasWitnessUtxo && !inp.hasNonWitnessUtxo) {
      findings.push({
        code: "PSBT_MISSING_UTXO",
        severity: "CRITICAL",
        field: `input[${inp.index}]`,
        message: `Input #${inp.index} has neither WITNESS_UTXO nor NON_WITNESS_UTXO (blind fee spoofing risk)`,
      });
    }

    if (inp.utxoValueSats === undefined) {
      allInputsHaveValue = false;
    } else {
      totalInputSats += inp.utxoValueSats;
    }

    if (!policy.allowNonAllSighash) {
      if (inp.sighashType !== undefined && isDangerousSighash(inp.sighashType)) {
        findings.push({
          code: "PSBT_DANGEROUS_SIGHASH",
          severity: "CRITICAL",
          field: `input[${inp.index}]`,
          message: `Input #${inp.index} requests dangerous sighash ${describeSighash(inp.sighashType)} (SIGHASH_NONE/SINGLE/ANYONECANPAY downgrade)`,
        });
      }
      for (const psSigHash of inp.partialSigSighashTypes) {
        if (isDangerousSighash(psSigHash)) {
          findings.push({
            code: "PSBT_DANGEROUS_PARTIAL_SIGHASH",
            severity: "CRITICAL",
            field: `input[${inp.index}]`,
            message: `Input #${inp.index} carries partial signature with dangerous sighash ${describeSighash(psSigHash)}`,
          });
        }
      }
    }
  }

  let totalOutputSats = 0n;
  const dustLimit = policy.dustThresholdSats ?? 546n;
  const taprootDustLimit = policy.taprootDustThresholdSats ?? 330n;
  const maxOpReturnBurn = policy.maxOpReturnBurnSats ?? 0n;
  const allowSet =
    policy.allowedOutputAddresses || policy.knownChangeAddresses
      ? new Set(
          [
            ...(policy.allowedOutputAddresses ?? []),
            ...(policy.knownChangeAddresses ?? []),
          ].map((a) => a.toLowerCase()),
        )
      : null;

  for (const out of parsedOutputs) {
    totalOutputSats += out.valueSats;

    if (out.scriptType === "OP_RETURN") {
      if (!policy.allowOpReturn || out.valueSats > maxOpReturnBurn) {
        findings.push({
          code: "PSBT_SILENT_OP_RETURN_BURN",
          severity: "CRITICAL",
          field: `output[${out.index}]`,
          message: `Output #${out.index} is an unapproved OP_RETURN output burning ${out.valueSats.toString()} sats`,
        });
      }
    } else {
      const effectiveDust = out.scriptType === "P2TR" ? taprootDustLimit : dustLimit;
      if (out.valueSats < effectiveDust) {
        findings.push({
          code: "PSBT_DUST_OUTPUT",
          severity: "HIGH",
          field: `output[${out.index}]`,
          message: `Output #${out.index} (${out.valueSats.toString()} sats) is below dust threshold (${effectiveDust.toString()} sats)`,
        });
      }

      if (allowSet !== null) {
        if (!out.address || !allowSet.has(out.address.toLowerCase())) {
          findings.push({
            code: "PSBT_UNWHITELISTED_OUTPUT",
            severity: "CRITICAL",
            field: `output[${out.index}]`,
            message: `Output #${out.index} destination '${out.address ?? out.scriptType}' is NOT in allowed/change whitelist (change-hijack risk)`,
          });
        }
      }
    }
  }

  let feeSats: bigint | undefined;
  let feeBps: number | undefined;

  if (allInputsHaveValue) {
    if (totalOutputSats > totalInputSats) {
      findings.push({
        code: "PSBT_NEGATIVE_FEE",
        severity: "CRITICAL",
        message: `Outputs (${totalOutputSats.toString()} sats) exceed inputs (${totalInputSats.toString()} sats)`,
      });
    } else {
      feeSats = totalInputSats - totalOutputSats;
      feeBps =
        totalOutputSats > 0n
          ? Number((feeSats * 10_000n) / totalOutputSats)
          : 100_000;

      if (feeSats > policy.maxFeeSats) {
        findings.push({
          code: "PSBT_EXCESSIVE_FEE_SATS",
          severity: "CRITICAL",
          message: `Miner fee ${feeSats.toString()} sats exceeds maxFeeSats ${policy.maxFeeSats.toString()}`,
        });
      }
      if (feeBps > policy.maxFeeBps) {
        findings.push({
          code: "PSBT_EXCESSIVE_FEE_BPS",
          severity: "CRITICAL",
          message: `Miner fee ratio ${feeBps} bps exceeds maxFeeBps ${policy.maxFeeBps}`,
        });
      }
    }
  }

  const blocking = findings.filter(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH",
  );

  return {
    valid: true,
    allowed: blocking.length === 0,
    txVersion: rawTx.version,
    txLocktime: rawTx.locktime,
    inputs: parsedInputs,
    outputs: parsedOutputs,
    totalInputSats: allInputsHaveValue ? totalInputSats : undefined,
    totalOutputSats,
    feeSats,
    feeBps,
    findings,
  };
}

export interface BuildPsbtInputSpec {
  prevTxidHex: string;
  prevVout: number;
  witnessUtxoSats?: bigint;
  witnessUtxoScriptPubKeyHex?: string;
  sighashType?: number;
  sequence?: number;
}

export interface BuildPsbtOutputSpec {
  valueSats: bigint;
  scriptPubKeyHex: string;
}

/**
 * Builds a canonical BIP-174 binary PSBT (magic 0x70736274ff + global unsigned tx + input/output maps)
 * for deterministic unit testing and adversarial fuzz generation.
 */
export function buildPsbtBinary(params: {
  version?: number;
  locktime?: number;
  inputs: BuildPsbtInputSpec[];
  outputs: BuildPsbtOutputSpec[];
}): Uint8Array {
  const txChunks: Uint8Array[] = [];
  txChunks.push(u32le(params.version ?? 2));
  txChunks.push(writeCompactSize(params.inputs.length));
  for (const inp of params.inputs) {
    const txidBE = Uint8Array.from(Buffer.from(inp.prevTxidHex, "hex"));
    txChunks.push(txidBE.reverse());
    txChunks.push(u32le(inp.prevVout));
    txChunks.push(Uint8Array.from([0x00])); // empty scriptSig per BIP-174
    txChunks.push(u32le(inp.sequence ?? 0xfffffffd));
  }
  txChunks.push(writeCompactSize(params.outputs.length));
  for (const out of params.outputs) {
    txChunks.push(u64le(out.valueSats));
    const script = Uint8Array.from(Buffer.from(out.scriptPubKeyHex, "hex"));
    txChunks.push(writeCompactSize(script.length));
    txChunks.push(script);
  }
  txChunks.push(u32le(params.locktime ?? 0));
  const unsignedTx = concatBytes(txChunks);

  const psbtChunks: Uint8Array[] = [PSBT_MAGIC];
  // Global map: key=0x00 -> unsignedTx
  psbtChunks.push(writeCompactSize(1), Uint8Array.from([0x00]));
  psbtChunks.push(writeCompactSize(unsignedTx.length), unsignedTx);
  psbtChunks.push(Uint8Array.from([0x00])); // end global map

  // Input maps
  for (const inp of params.inputs) {
    if (inp.witnessUtxoSats !== undefined && inp.witnessUtxoScriptPubKeyHex) {
      const script = Uint8Array.from(Buffer.from(inp.witnessUtxoScriptPubKeyHex, "hex"));
      const utxoVal = concatBytes([
        u64le(inp.witnessUtxoSats),
        writeCompactSize(script.length),
        script,
      ]);
      psbtChunks.push(writeCompactSize(1), Uint8Array.from([0x01]));
      psbtChunks.push(writeCompactSize(utxoVal.length), utxoVal);
    }
    if (inp.sighashType !== undefined) {
      psbtChunks.push(writeCompactSize(1), Uint8Array.from([0x03]));
      psbtChunks.push(writeCompactSize(4), u32le(inp.sighashType));
    }
    psbtChunks.push(Uint8Array.from([0x00])); // end input map
  }

  // Output maps (empty)
  for (let i = 0; i < params.outputs.length; i++) {
    psbtChunks.push(Uint8Array.from([0x00]));
  }

  return concatBytes(psbtChunks);
}
