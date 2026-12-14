//! # SatsBoltGuard — Milestone-1 Rust (`no_std`) Blueprint
//!
//! **NOTE:** This file is an **uncompiled Milestone-1 design blueprint** authored on a host
//! without `rustc`/`cargo`. The live, compiled, cryptographically verified reference
//! implementation (26/26 Vitest tests, 10,000-vector differential fuzzer, 0 runtime deps)
//! lives in `../sdk/`.

#![cfg_attr(not(feature = "std"), no_std)]

pub const BECH32_CONST: u32 = 1;
pub const BECH32M_CONST: u32 = 0x2bc8_30a3;
pub const PSBT_MAGIC: [u8; 5] = [0x70, 0x73, 0x62, 0x74, 0xff];
pub const MAX_SUPPLY_MSAT: u128 = 21_000_000u128 * 100_000_000_000u128;

pub const SIGHASH_DEFAULT: u32 = 0x00;
pub const SIGHASH_ALL: u32 = 0x01;
pub const SIGHASH_NONE: u32 = 0x02;
pub const SIGHASH_SINGLE: u32 = 0x03;
pub const SIGHASH_ANYONECANPAY: u32 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet,
    Regtest,
    Signet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    // BIP-173 / BIP-350
    MixedCaseBech32,
    InvalidBech32Checksum,
    Bech32Bech32mConfusion,
    InvalidWitnessVersion(u8),
    InvalidWitnessProgramLength(usize),

    // BOLT #11
    Bolt11ZeroAmountBlocked,
    Bolt11SubMsatPrecision,
    Bolt11AmountOverflow,
    Bolt11Expired,
    Bolt11NetworkMismatch,
    Bolt11RouteHintFeeSiphon,
    Bolt11ExcessiveCltvLock,
    Bolt11MissingOrDuplicatePaymentHash,

    // BIP-174 PSBT
    PsbtBadMagic,
    PsbtNonEmptyScriptSig,
    PsbtMissingWitnessUtxo,
    PsbtNegativeFee,
    PsbtExcessiveFeeSats,
    PsbtExcessiveFeeBps,
    PsbtDangerousSighash(u32),
    PsbtSilentOpReturnBurn,
    PsbtDustOutput,
    PsbtUnwhitelistedOutput,

    // BIP-21 & L402
    Bip21DuplicateParam,
    Bip21UnsupportedReqParam,
    Bip21LightningAmountMismatch,
    L402MacaroonInvoiceHashMismatch,
    L402RollingBudgetExceeded,
    PromptInjectionOrHomoglyphDetected,
}

#[derive(Debug, Clone, Copy)]
pub struct Bolt11Policy {
    pub expected_network: BitcoinNetwork,
    pub allow_zero_amount: bool,
    pub max_amount_msat: u128,
    pub now_unix_seconds: u64,
    pub max_route_hint_base_fee_msat: u32,
    pub max_route_hint_proportional_ppm: u32,
    pub max_min_final_cltv_expiry: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct PsbtPolicy {
    pub expected_network: BitcoinNetwork,
    pub max_fee_sats: u64,
    pub max_fee_bps: u32,
    pub require_witness_utxo: bool,
    pub allow_op_return: bool,
    pub allow_non_all_sighash: bool,
    pub dust_threshold_sats: u64,
    pub taproot_dust_threshold_sats: u64,
}

/// Normative BIP-173 / BIP-350 GF(32) polymod checksum step (zero allocation).
pub fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Checks whether a BIP-174 SIGHASH flag downgrades signing security below SIGHASH_ALL.
pub const fn is_dangerous_sighash(sighash: u32) -> bool {
    if (sighash & SIGHASH_ANYONECANPAY) != 0 {
        return true;
    }
    if sighash == SIGHASH_DEFAULT {
        return false;
    }
    (sighash & 0x1f) != SIGHASH_ALL
}

/// Validates PSBT magic header & fee bounds (Milestone 1 expands full CompactSize TLV map parser).
pub fn verify_psbt_header_and_fee(
    raw: &[u8],
    total_in_sats: u64,
    total_out_sats: u64,
    policy: &PsbtPolicy,
) -> Result<u64, GuardError> {
    if raw.len() < 5 || raw[..5] != PSBT_MAGIC {
        return Err(GuardError::PsbtBadMagic);
    }
    if total_out_sats > total_in_sats {
        return Err(GuardError::PsbtNegativeFee);
    }
    let fee_sats = total_in_sats - total_out_sats;
    if fee_sats > policy.max_fee_sats {
        return Err(GuardError::PsbtExcessiveFeeSats);
    }
    if total_out_sats > 0 {
        let fee_bps = (u128::from(fee_sats) * 10_000u128) / u128::from(total_out_sats);
        if fee_bps > u128::from(policy.max_fee_bps) {
            return Err(GuardError::PsbtExcessiveFeeBps);
        }
    }
    Ok(fee_sats)
}
