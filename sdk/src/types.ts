export type BitcoinNetwork = "mainnet" | "testnet" | "regtest" | "signet";

export type Bech32Encoding = "bech32" | "bech32m";

export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface SecurityFinding {
  code: string;
  severity: Severity;
  message: string;
  field?: string;
}

export interface Bech32DecodeResult {
  valid: boolean;
  hrp?: string;
  words?: number[];
  encoding?: Bech32Encoding;
  error?: string;
  errorCode?: string;
}

export type SegWitAddressType =
  | "P2WPKH"
  | "P2WSH"
  | "P2TR"
  | "WITNESS_V1_NON_TAPROOT"
  | "WITNESS_FUTURE";

export interface SegWitValidationResult {
  valid: boolean;
  address: string;
  network?: BitcoinNetwork;
  hrp?: string;
  encoding?: Bech32Encoding;
  witnessVersion?: number;
  witnessProgramHex?: string;
  scriptPubKeyHex?: string;
  addressType?: SegWitAddressType;
  error?: string;
  errorCode?: string;
}

export interface Base58CheckResult {
  valid: boolean;
  address: string;
  network?: BitcoinNetwork;
  version?: number;
  addressType?: "P2PKH" | "P2SH";
  hashHex?: string;
  error?: string;
  errorCode?: string;
}

export interface Bolt11RouteHintHop {
  pubkeyHex: string;
  shortChannelIdHex: string;
  feeBaseMsat: number;
  feeProportionalMillionths: number;
  cltvExpiryDelta: number;
}

export interface DecodedBolt11Invoice {
  valid: boolean;
  raw: string;
  hrp?: string;
  network?: BitcoinNetwork;
  currencyPrefix?: string;
  amountMsat?: bigint | null;
  amountSats?: bigint | null;
  timestamp?: number;
  expirySeconds?: number;
  expiresAt?: number;
  paymentHashHex?: string;
  paymentSecretHex?: string;
  description?: string;
  descriptionHashHex?: string;
  payeePubkeyHex?: string;
  minFinalCltvExpiry?: number;
  fallbackAddress?: string;
  routeHints?: Bolt11RouteHintHop[];
  signatureHex?: string;
  recoveryId?: number;
  signingDigestHex?: string;
  findings: SecurityFinding[];
  error?: string;
  errorCode?: string;
}

export interface Bolt11Policy {
  expectedNetwork?: BitcoinNetwork;
  allowZeroAmount?: boolean;
  maxAmountMsat?: bigint;
  nowUnixSeconds?: number;
  maxRouteHintBaseFeeMsat?: number;
  maxRouteHintProportionalPpm?: number;
  maxMinFinalCltvExpiry?: number;
  scanDescriptionForInjection?: boolean;
}

export interface Bolt11GuardDecision {
  allowed: boolean;
  invoice: DecodedBolt11Invoice;
  findings: SecurityFinding[];
  reasons: string[];
}

export type OutputScriptType =
  | "P2WPKH"
  | "P2WSH"
  | "P2TR"
  | "P2PKH"
  | "P2SH"
  | "OP_RETURN"
  | "UNKNOWN";

export interface PsbtParsedOutput {
  index: number;
  valueSats: bigint;
  scriptPubKeyHex: string;
  scriptType: OutputScriptType;
  address?: string;
  opReturnDataHex?: string;
}

export interface PsbtParsedInput {
  index: number;
  prevTxidHex: string;
  prevVout: number;
  sequence: number;
  hasWitnessUtxo: boolean;
  hasNonWitnessUtxo: boolean;
  utxoValueSats?: bigint;
  utxoScriptPubKeyHex?: string;
  sighashType?: number;
  partialSigSighashTypes: number[];
}

export interface PsbtGuardPolicy {
  network?: BitcoinNetwork;
  maxFeeSats: bigint;
  maxFeeBps: number;
  requireWitnessUtxo?: boolean;
  allowOpReturn?: boolean;
  maxOpReturnBurnSats?: bigint;
  dustThresholdSats?: bigint;
  taprootDustThresholdSats?: bigint;
  allowNonAllSighash?: boolean;
  allowedOutputAddresses?: string[];
  knownChangeAddresses?: string[];
}

export interface PsbtGuardResult {
  valid: boolean;
  allowed: boolean;
  txVersion?: number;
  txLocktime?: number;
  inputs: PsbtParsedInput[];
  outputs: PsbtParsedOutput[];
  totalInputSats?: bigint;
  totalOutputSats?: bigint;
  feeSats?: bigint;
  feeBps?: number;
  findings: SecurityFinding[];
  error?: string;
  errorCode?: string;
}

export interface Bip21ParseResult {
  valid: boolean;
  allowed: boolean;
  raw: string;
  address?: string;
  addressKind?: "SEGWIT" | "BASE58";
  network?: BitcoinNetwork;
  amountSats?: bigint | null;
  label?: string;
  message?: string;
  lightningRaw?: string;
  lightningDecoded?: DecodedBolt11Invoice;
  params: Record<string, string>;
  findings: SecurityFinding[];
  error?: string;
  errorCode?: string;
}

export interface Bip21Policy {
  expectedNetwork?: BitcoinNetwork;
  maxAmountSats?: bigint;
  allowZeroAmountLightning?: boolean;
  nowUnixSeconds?: number;
  scanMemoForInjection?: boolean;
  expectedRecipientAddress?: string;
}

export interface FirewallScanResult {
  clean: boolean;
  findings: SecurityFinding[];
  normalizedPreview: string;
}

export interface AuditLogPayload {
  action: string;
  decision: "ALLOW" | "BLOCK";
  actor: string;
  target: string;
  amountSats?: string;
  paymentHashHex?: string;
  reasons: string[];
  timestampIso: string;
}

export interface AuditChainEntry {
  index: number;
  prevHash: string;
  payload: AuditLogPayload;
  entryHash: string;
  signatureBase64: string;
}

export interface L402Challenge {
  scheme: "L402" | "LSAT";
  macaroonBase64: string;
  invoiceRaw: string;
}

export interface L402MacaroonPayload {
  version: number;
  identifier: string;
  paymentHashHex: string;
  caveats: string[];
  signatureHex: string;
}

export interface L402FirewallPolicy {
  expectedNetwork: BitcoinNetwork;
  maxPerRequestSats: bigint;
  maxRollingWindowSats: bigint;
  rollingWindowSeconds: number;
  allowedHosts?: string[];
  allowZeroAmount?: boolean;
  maxRouteHintBaseFeeMsat?: number;
  maxRouteHintProportionalPpm?: number;
  nowUnixSeconds?: number;
}
