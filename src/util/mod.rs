//! Miscellaneous helpers

use std::time::SystemTime;

#[allow(dead_code)]
mod bits;
mod bloom_filter;
/// Reading length-prefixed data without trusting the length
pub mod bounded_read;
/// secp256k1 ECDSA sign and verify over a digest or a buffer, in plain bytes
pub mod ecdsa;
#[allow(dead_code)]
mod future;
#[allow(dead_code)]
mod hash160;
mod hash256;
#[allow(dead_code)]
mod latch;
pub mod rx;
mod serdes;
/// SHA-1 hashing helper
pub mod sha1;
/// SHA-256 hashing helper
pub mod sha256;
/// SipHash-2-4, for BIP152 short transaction IDs
pub mod siphash;
pub(crate) mod var_int;

/// Error types used throughout the crate
pub mod errors;

pub(crate) use self::bits::{lshift, rshift, Bits};
// #[allow(dead_code)]
pub use self::bloom_filter::{
    BloomFilter, BLOOM_FILTER_MAX_FILTER_SIZE, BLOOM_FILTER_MAX_HASH_FUNCS,
};
pub(crate) use self::bounded_read::string_from_raw_bytes;
pub use self::bounded_read::{bounded_capacity, read_exact_vec, MAX_PREALLOC_ELEMENTS};
pub use self::errors::ChainGangError;
pub use self::hash160::{hash160, Hash160};
pub use self::hash256::{sha256d, Hash256};
pub use self::serdes::serde_bytes;
#[allow(unused_imports)]
pub use self::serdes::Serializable;
pub use self::siphash::{siphash24, siphash_hash256};
/// Holds secret bytes and wipes them when dropped, as
/// [`crate::wallet::wif_to_network_and_private_key_bytes`] returns them.
/// Re-exported so a caller can name the type without a `zeroize` dependency
/// of its own, whose version would then have to match chain-gang's.
pub use zeroize::Zeroizing;

/// Gets the time in seconds since a time in the past
pub fn secs_since(time: SystemTime) -> u32 {
    SystemTime::now().duration_since(time).unwrap().as_secs() as u32
}

/// Block height that BCH and BTC forked on mainnet
pub const BITCOIN_CASH_FORK_HEIGHT_MAINNET: i32 = 478558;

/// Block height that BCH and BTC forked on testnet
pub const BITCOIN_CASH_FORK_HEIGHT_TESTNET: i32 = 1155875;

/// Block height that activated the genesis upgrade on mainnet
pub const GENESIS_UPGRADE_HEIGHT_MAINNET: i32 = 620538;

/// Block height that activated the genesis upgrade on testnet
pub const GENESIS_UPGRADE_HEIGHT_TESTNET: i32 = 1344302;
