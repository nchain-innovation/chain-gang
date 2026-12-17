//! Wallet and key management

mod extended_key;
mod hd_wallet;
mod hd_watch_wallet;
mod mnemonic;

/// Base58Check encoding and decoding.
pub mod base58_checksum;
#[allow(clippy::module_inception)]
/// Keys, addresses and transaction signing.
pub mod wallet;

pub use self::extended_key::{
    derive_extended_key, master_extended_key_from_seed, ExtendedKey, ExtendedKeyType,
    BIP32_MASTER_SEED_KEY, HARDENED_KEY, INVALID_CHILD_KEY_MSG, MAINNET_PRIVATE_EXTENDED_KEY,
    MAINNET_PUBLIC_EXTENDED_KEY, MIN_BIP32_SEED_LENGTH, TESTNET_PRIVATE_EXTENDED_KEY,
    TESTNET_PUBLIC_EXTENDED_KEY,
};
pub use self::hd_wallet::{bip32_path, bip44_path, HdWallet, BSV_COIN_TYPE};
pub use self::hd_watch_wallet::{
    scan_address_indices, watch_bip32_path, watch_bip44_path, HdWatchWallet, DEFAULT_GAP_LIMIT,
};
pub use self::mnemonic::{
    load_wordlist, mnemonic_decode, mnemonic_encode, mnemonic_parse, mnemonic_to_seed,
    mnemonic_to_seed_validated, Wordlist, BIP39_ENTROPY_LENGTHS, BIP39_PBKDF2_ITERATIONS,
    BIP39_SALT_PREFIX, BIP39_WORD_COUNTS,
};

pub use self::wallet::{
    create_sighash, create_sighash_checksig_index, decode_wif, encode_wif, public_key_to_address,
    wif_prefix, wif_to_network_and_private_key_bytes, Wallet, MAIN_PRIVATE_KEY, TEST_PRIVATE_KEY,
};
