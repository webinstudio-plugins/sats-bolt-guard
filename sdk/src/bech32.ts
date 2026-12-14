import { createHash } from "node:crypto";
import type {
  Base58CheckResult,
  Bech32DecodeResult,
  Bech32Encoding,
  BitcoinNetwork,
  SegWitAddressType,
  SegWitValidationResult,
} from "./types.js";

export const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
export const BECH32_CONST = 1;
export const BECH32M_CONST = 0x2bc830a3;

const CHARSET_MAP: ReadonlyMap<string, number> = new Map(
  [...BECH32_CHARSET].map((ch, idx) => [ch, idx]),
);

const POLYMOD_GENERATORS = [
  0x3b6a57b2,
  0x26508e6d,
  0x1ea119fa,
  0x3d4233dd,
  0x2a1462b3,
] as const;

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP: ReadonlyMap<string, number> = new Map(
  [...BASE58_ALPHABET].map((ch, idx) => [ch, idx]),
);

export function bech32Polymod(values: readonly number[]): number {
  let chk = 1;
  for (let p = 0; p < values.length; p++) {
    const v = values[p]!;
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) {
        chk = (chk ^ POLYMOD_GENERATORS[i]!) >>> 0;
      }
    }
  }
  return chk >>> 0;
}

export function bech32HrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) >>> 5);
  }
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) & 31);
  }
  return ret;
}

export function bech32CreateChecksum(
  hrp: string,
  data: readonly number[],
  encoding: Bech32Encoding,
): number[] {
  const values = [...bech32HrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0];
  const specConst = encoding === "bech32m" ? BECH32M_CONST : BECH32_CONST;
  const polymod = (bech32Polymod(values) ^ specConst) >>> 0;
  const ret: number[] = [];
  for (let i = 0; i < 6; i++) {
    ret.push((polymod >>> (5 * (5 - i))) & 31);
  }
  return ret;
}

export function encodeBech32(
  hrp: string,
  data: readonly number[],
  encoding: Bech32Encoding,
): string {
  const lowerHrp = hrp.toLowerCase();
  const checksum = bech32CreateChecksum(lowerHrp, data, encoding);
  const combined = [...data, ...checksum];
  let out = `${lowerHrp}1`;
  for (const d of combined) {
    if (d < 0 || d > 31) {
      throw new Error(`Invalid 5-bit Bech32 word: ${d}`);
    }
    out += BECH32_CHARSET[d]!;
  }
  return out;
}

export interface DecodeBech32Options {
  maxLength?: number;
}

export function decodeBech32(
  input: string,
  options: DecodeBech32Options = {},
): Bech32DecodeResult {
  const maxLength = options.maxLength ?? 90;
  if (input.length === 0) {
    return { valid: false, errorCode: "EMPTY_INPUT", error: "Bech32 input is empty" };
  }
  if (input.length > maxLength) {
    return {
      valid: false,
      errorCode: "EXCEEDS_MAX_LENGTH",
      error: `Bech32 length ${input.length} exceeds limit ${maxLength}`,
    };
  }

  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code < 33 || code > 126) {
      return {
        valid: false,
        errorCode: "INVALID_CHAR_RANGE",
        error: `Character out of printable ASCII range (33..126) at index ${i}`,
      };
    }
    if (code >= 97 && code <= 122) hasLower = true;
    if (code >= 65 && code <= 90) hasUpper = true;
  }

  if (hasLower && hasUpper) {
    return {
      valid: false,
      errorCode: "MIXED_CASE",
      error: "Mixed-case Bech32 strings are strictly forbidden by BIP-173/BIP-350",
    };
  }

  const lower = input.toLowerCase();
  const pos = lower.lastIndexOf("1");
  if (pos === -1) {
    return {
      valid: false,
      errorCode: "NO_SEPARATOR",
      error: "Missing Bech32 '1' separator character",
    };
  }
  if (pos < 1) {
    return {
      valid: false,
      errorCode: "EMPTY_HRP",
      error: "Empty Bech32 human-readable part (HRP)",
    };
  }
  if (pos + 7 > lower.length) {
    return {
      valid: false,
      errorCode: "TOO_SHORT_CHECKSUM",
      error: "Data part shorter than 6-character checksum",
    };
  }

  const hrp = lower.slice(0, pos);
  const dataPart = lower.slice(pos + 1);
  const decoded: number[] = [];
  for (let i = 0; i < dataPart.length; i++) {
    const ch = dataPart[i]!;
    const v = CHARSET_MAP.get(ch);
    if (v === undefined) {
      return {
        valid: false,
        errorCode: "INVALID_DATA_CHAR",
        error: `Invalid Bech32 data character '${ch}' at offset ${i}`,
      };
    }
    decoded.push(v);
  }

  const polymod = bech32Polymod([...bech32HrpExpand(hrp), ...decoded]);
  let encoding: Bech32Encoding;
  if (polymod === BECH32_CONST) {
    encoding = "bech32";
  } else if (polymod === BECH32M_CONST) {
    encoding = "bech32m";
  } else {
    return {
      valid: false,
      errorCode: "INVALID_CHECKSUM",
      error: "Invalid Bech32/Bech32m checksum",
    };
  }

  return {
    valid: true,
    hrp,
    words: decoded.slice(0, -6),
    encoding,
  };
}

export function convertBits(
  data: readonly number[],
  fromBits: number,
  toBits: number,
  pad: boolean,
): number[] | null {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << toBits) - 1;
  const maxAcc = (1 << (fromBits + toBits - 1)) - 1;

  for (let i = 0; i < data.length; i++) {
    const value = data[i]!;
    if (value < 0 || value >>> fromBits !== 0) {
      return null;
    }
    acc = ((acc << fromBits) | value) & maxAcc;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) {
      ret.push((acc << (toBits - bits)) & maxv);
    }
  } else {
    if (bits >= fromBits) {
      return null;
    }
    if (((acc << (toBits - bits)) & maxv) !== 0) {
      return null;
    }
  }

  return ret;
}

export function hrpToNetwork(hrp: string): BitcoinNetwork | null {
  switch (hrp.toLowerCase()) {
    case "bc":
      return "mainnet";
    case "tb":
      return "testnet";
    case "bcrt":
      return "regtest";
    default:
      return null;
  }
}

export function networkToHrp(network: BitcoinNetwork): string {
  switch (network) {
    case "mainnet":
      return "bc";
    case "testnet":
    case "signet":
      return "tb";
    case "regtest":
      return "bcrt";
  }
}

export function encodeSegWitAddress(
  hrp: string,
  witnessVersion: number,
  witnessProgram: Uint8Array | readonly number[],
): string {
  if (witnessVersion < 0 || witnessVersion > 16) {
    throw new Error(`Invalid witness version: ${witnessVersion}`);
  }
  const programArr = Array.from(witnessProgram);
  if (programArr.length < 2 || programArr.length > 40) {
    throw new Error(`Invalid witness program length: ${programArr.length}`);
  }
  if (witnessVersion === 0 && programArr.length !== 20 && programArr.length !== 32) {
    throw new Error(`SegWit v0 requires 20 or 32 byte program, got ${programArr.length}`);
  }
  const words = convertBits(programArr, 8, 5, true);
  if (!words) {
    throw new Error("Failed converting witness program bits");
  }
  const encoding: Bech32Encoding = witnessVersion === 0 ? "bech32" : "bech32m";
  return encodeBech32(hrp, [witnessVersion, ...words], encoding);
}

export interface ValidateSegWitOptions {
  expectedNetwork?: BitcoinNetwork;
  strictTaprootV1Length?: boolean;
}

export function validateSegWitAddress(
  address: string,
  options: ValidateSegWitOptions = {},
): SegWitValidationResult {
  const decoded = decodeBech32(address, { maxLength: 90 });
  if (!decoded.valid || !decoded.hrp || !decoded.words || !decoded.encoding) {
    return {
      valid: false,
      address,
      errorCode: decoded.errorCode ?? "BECH32_DECODE_FAILED",
      error: decoded.error ?? "Invalid Bech32 encoding",
    };
  }

  const network = hrpToNetwork(decoded.hrp);
  if (!network) {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      errorCode: "UNKNOWN_HRP",
      error: `Unsupported Bitcoin witness HRP '${decoded.hrp}'`,
    };
  }

  if (options.expectedNetwork) {
    const normalizedExpected =
      options.expectedNetwork === "signet" ? "testnet" : options.expectedNetwork;
    if (network !== normalizedExpected) {
      return {
        valid: false,
        address,
        hrp: decoded.hrp,
        network,
        errorCode: "NETWORK_MISMATCH",
        error: `Address network '${network}' does not match expected '${options.expectedNetwork}'`,
      };
    }
  }

  if (decoded.words.length < 1) {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      errorCode: "MISSING_WITNESS_VERSION",
      error: "Missing witness version word",
    };
  }

  const witnessVersion = decoded.words[0]!;
  if (witnessVersion > 16) {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      witnessVersion,
      errorCode: "INVALID_WITNESS_VERSION",
      error: `Witness version ${witnessVersion} out of range (0..16)`,
    };
  }

  if (witnessVersion === 0 && decoded.encoding !== "bech32") {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      witnessVersion,
      encoding: decoded.encoding,
      errorCode: "BECH32_BECH32M_CONFUSION",
      error: "SegWit v0 addresses MUST use Bech32 (BIP-173), not Bech32m",
    };
  }

  if (witnessVersion >= 1 && decoded.encoding !== "bech32m") {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      witnessVersion,
      encoding: decoded.encoding,
      errorCode: "BECH32_BECH32M_CONFUSION",
      error: `SegWit v${witnessVersion} / Taproot addresses MUST use Bech32m (BIP-350), not Bech32`,
    };
  }

  const program = convertBits(decoded.words.slice(1), 5, 8, false);
  if (program === null) {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      witnessVersion,
      encoding: decoded.encoding,
      errorCode: "INVALID_PADDING",
      error: "Non-zero or excessive bit padding in witness program",
    };
  }

  if (program.length < 2 || program.length > 40) {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      witnessVersion,
      encoding: decoded.encoding,
      errorCode: "INVALID_PROGRAM_LENGTH",
      error: `Witness program length ${program.length} outside BIP-141 bounds (2..40 bytes)`,
    };
  }

  if (witnessVersion === 0 && program.length !== 20 && program.length !== 32) {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      witnessVersion,
      encoding: decoded.encoding,
      errorCode: "INVALID_V0_PROGRAM_LENGTH",
      error: `SegWit v0 witness program must be 20 or 32 bytes, got ${program.length}`,
    };
  }

  if (options.strictTaprootV1Length && witnessVersion === 1 && program.length !== 32) {
    return {
      valid: false,
      address,
      hrp: decoded.hrp,
      network,
      witnessVersion,
      encoding: decoded.encoding,
      errorCode: "INVALID_TAPROOT_LENGTH",
      error: `BIP-341 Taproot v1 witness program must be 32 bytes, got ${program.length}`,
    };
  }

  let addressType: SegWitAddressType;
  if (witnessVersion === 0) {
    addressType = program.length === 20 ? "P2WPKH" : "P2WSH";
  } else if (witnessVersion === 1) {
    addressType = program.length === 32 ? "P2TR" : "WITNESS_V1_NON_TAPROOT";
  } else {
    addressType = "WITNESS_FUTURE";
  }

  const versionOpcode = witnessVersion === 0 ? 0x00 : 0x50 + witnessVersion;
  const scriptBytes = Uint8Array.from([versionOpcode, program.length, ...program]);
  const witnessProgramHex = Buffer.from(program).toString("hex");
  const scriptPubKeyHex = Buffer.from(scriptBytes).toString("hex");

  return {
    valid: true,
    address,
    network,
    hrp: decoded.hrp,
    encoding: decoded.encoding,
    witnessVersion,
    witnessProgramHex,
    scriptPubKeyHex,
    addressType,
  };
}

export function doubleSha256(data: Uint8Array): Buffer {
  const first = createHash("sha256").update(data).digest();
  return createHash("sha256").update(first).digest();
}

export function encodeBase58Check(version: number, payload: Uint8Array): string {
  const body = new Uint8Array(1 + payload.length);
  body[0] = version & 0xff;
  body.set(payload, 1);
  const checksum = doubleSha256(body).subarray(0, 4);
  const full = new Uint8Array(body.length + 4);
  full.set(body, 0);
  full.set(checksum, body.length);

  let num = 0n;
  for (const byte of full) {
    num = (num << 8n) + BigInt(byte);
  }
  let encoded = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    num = num / 58n;
    encoded = BASE58_ALPHABET[rem]! + encoded;
  }
  for (const byte of full) {
    if (byte === 0) {
      encoded = "1" + encoded;
    } else {
      break;
    }
  }
  return encoded;
}

export function validateBase58CheckAddress(
  address: string,
  expectedNetwork?: BitcoinNetwork,
): Base58CheckResult {
  if (address.length < 26 || address.length > 35) {
    return {
      valid: false,
      address,
      errorCode: "BASE58_INVALID_LENGTH",
      error: `Base58Check address length ${address.length} out of valid range (26..35)`,
    };
  }

  let leadingZeros = 0;
  for (let i = 0; i < address.length && address[i] === "1"; i++) {
    leadingZeros++;
  }

  let num = 0n;
  for (let i = 0; i < address.length; i++) {
    const val = BASE58_MAP.get(address[i]!);
    if (val === undefined) {
      return {
        valid: false,
        address,
        errorCode: "BASE58_INVALID_CHAR",
        error: `Invalid Base58 character '${address[i]}' at index ${i}`,
      };
    }
    num = num * 58n + BigInt(val);
  }

  const bytes: number[] = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  const decoded = new Uint8Array(leadingZeros + bytes.length);
  decoded.set(bytes, leadingZeros);

  if (decoded.length !== 25) {
    return {
      valid: false,
      address,
      errorCode: "BASE58_INVALID_PAYLOAD_LENGTH",
      error: `Base58Check decoded length must be 25 bytes, got ${decoded.length}`,
    };
  }

  const payload = decoded.subarray(0, 21);
  const checksum = decoded.subarray(21, 25);
  const expectedChecksum = doubleSha256(payload).subarray(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expectedChecksum[i]) {
      return {
        valid: false,
        address,
        errorCode: "BASE58_INVALID_CHECKSUM",
        error: "Base58Check double-SHA256 checksum verification failed",
      };
    }
  }

  const version = payload[0]!;
  let network: BitcoinNetwork;
  let addressType: "P2PKH" | "P2SH";
  if (version === 0x00) {
    network = "mainnet";
    addressType = "P2PKH";
  } else if (version === 0x05) {
    network = "mainnet";
    addressType = "P2SH";
  } else if (version === 0x6f) {
    network = "testnet";
    addressType = "P2PKH";
  } else if (version === 0xc4) {
    network = "testnet";
    addressType = "P2SH";
  } else {
    return {
      valid: false,
      address,
      version,
      errorCode: "BASE58_UNKNOWN_VERSION",
      error: `Unknown Bitcoin Base58 version byte 0x${version.toString(16)}`,
    };
  }

  if (expectedNetwork) {
    const normExp =
      expectedNetwork === "regtest" || expectedNetwork === "signet"
        ? "testnet"
        : expectedNetwork;
    if (network !== normExp) {
      return {
        valid: false,
        address,
        network,
        version,
        addressType,
        errorCode: "NETWORK_MISMATCH",
        error: `Base58 address network '${network}' does not match expected '${expectedNetwork}'`,
      };
    }
  }

  return {
    valid: true,
    address,
    network,
    version,
    addressType,
    hashHex: Buffer.from(payload.subarray(1)).toString("hex"),
  };
}
