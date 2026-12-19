//! Trading intents: the signed wish, its domain-tagged hash, its limit price.
//!
//! Byte-compatible with `apex_protocol.core.intent.intent.TradingIntent`.

use crate::json::Json;
use crate::sha256::sha256_parts;

/// Fixed-point price scale (quote units per base unit × 10^18).
pub const PRICE_SCALE: u128 = 1_000_000_000_000_000_000;

/// Side of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    /// Buy base with quote; limit price = quote / base (cap).
    Buy,
    /// Sell base for quote; limit price = quote / base (floor).
    Sell,
    /// Liquidation backstop (supplies the sell side, gets priority).
    Liquidate,
}

impl Action {
    /// Canonical string form (matches Python `ActionType.value`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Buy => "BUY",
            Self::Sell => "SELL",
            Self::Liquidate => "LIQUIDATE",
        }
    }

    /// Parse from canonical string.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "BUY" => Ok(Self::Buy),
            "SELL" => Ok(Self::Sell),
            "LIQUIDATE" => Ok(Self::Liquidate),
            other => Err(format!("unknown action {other:?}")),
        }
    }
}

/// A signed trading intent: *what* the trader wants, never *how*.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradingIntent {
    /// Trader address (hex Ed25519 public key).
    pub trader: String,
    /// Unique per trader.
    pub intent_id: i64,
    /// Buy / sell / liquidate.
    pub action: Action,
    /// `(base, quote)`.
    pub asset_pair: (String, String),
    /// Input amount in smallest units of the input asset.
    pub amount_in: u128,
    /// Minimum output (limit protection) in smallest units of the output asset.
    pub min_amount_out: u128,
    /// Unix timestamp at which the intent expires.
    pub deadline: i64,
    /// Anti-spam stake deposit.
    pub stake_deposit: u128,
    /// Hex signature over `signing_payload()`.
    pub signature: String,
    /// Monotonic per-trader nonce for replay prevention.
    pub nonce: u64,
    /// Liquidation / backstop intents get priority routing.
    pub priority: bool,
}

impl TradingIntent {
    /// Structural validation (independent of wall-clock time).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.asset_pair.0.is_empty() || self.asset_pair.1.is_empty() {
            return Err("asset_pair must be (base, quote)".into());
        }
        if self.amount_in == 0 {
            return Err("Amount must be positive".into());
        }
        if self.min_amount_out == 0 {
            return Err("Minimum output must be positive".into());
        }
        if self.stake_deposit == 0 {
            return Err("Stake deposit must be positive".into());
        }
        Ok(())
    }

    /// Canonical JSON dict (matches Python `to_dict`).
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("trader", Json::str(&self.trader)),
            ("intent_id", Json::i64(self.intent_id)),
            ("action", Json::str(self.action.as_str())),
            (
                "asset_pair",
                Json::arr(vec![
                    Json::str(&self.asset_pair.0),
                    Json::str(&self.asset_pair.1),
                ]),
            ),
            ("amount_in", Json::u128(self.amount_in)),
            ("min_amount_out", Json::u128(self.min_amount_out)),
            ("deadline", Json::i64(self.deadline)),
            ("stake_deposit", Json::u128(self.stake_deposit)),
            ("signature", Json::str(&self.signature)),
            ("nonce", Json::u64(self.nonce)),
            ("priority", Json::Bool(self.priority)),
        ])
    }

    /// Parse from the canonical dict.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn from_json(v: &Json) -> Result<Self, String> {
        let get = |k: &str| v.get(k).ok_or_else(|| format!("missing field {k:?}"));
        let pair = get("asset_pair")?.as_arr()?;
        if pair.len() != 2 {
            return Err("asset_pair must have two entries".into());
        }
        Ok(Self {
            trader: get("trader")?.as_str()?.to_string(),
            intent_id: get("intent_id")?.as_i64()?,
            action: Action::parse(get("action")?.as_str()?)?,
            asset_pair: (
                pair.first().ok_or("asset_pair[0]")?.as_str()?.to_string(),
                pair.get(1).ok_or("asset_pair[1]")?.as_str()?.to_string(),
            ),
            amount_in: get("amount_in")?.as_u128()?,
            min_amount_out: get("min_amount_out")?.as_u128()?,
            deadline: get("deadline")?.as_i64()?,
            stake_deposit: get("stake_deposit")?.as_u128()?,
            signature: get("signature")?.as_str()?.to_string(),
            nonce: u64::try_from(get("nonce")?.as_i64()?).map_err(|_| "nonce out of range")?,
            priority: get("priority").map_or(Ok(false), Json::as_bool)?,
        })
    }

    /// Canonical bytes that are signed (everything except `signature`).
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut v = self.to_json();
        if let Json::Obj(map) = &mut v {
            map.remove("signature");
        }
        v.canonical()
    }

    /// Domain-tagged intent hash: `sha256("APEX-INTENT" || canonical(intent))`.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        sha256_parts(&[b"APEX-INTENT", &self.to_json().canonical()])
    }
}

/// Integer fixed-point limit price for an intent (quote per base, ×10^18).
///
/// BUY: `(amount_in * PRICE_SCALE) // min_amount_out`.
/// SELL / LIQUIDATE: `ceil(min_amount_out * PRICE_SCALE / amount_in)`.
#[must_use]
pub const fn limit_price_fp(intent: &TradingIntent) -> u128 {
    match intent.action {
        Action::Buy => {
            // Python floor division on non-negative big ints.
            intent.amount_in.saturating_mul(PRICE_SCALE) / intent.min_amount_out
        }
        Action::Sell | Action::Liquidate => {
            // Python ceil division: -(-a // b) == (a + b - 1) // b for non-negative.
            let num = intent.min_amount_out.saturating_mul(PRICE_SCALE);
            let den = intent.amount_in;
            let q = num / den;
            if num % den == 0 {
                q
            } else {
                q.saturating_add(1)
            }
        }
    }
}
