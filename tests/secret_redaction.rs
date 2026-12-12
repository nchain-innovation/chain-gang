//! `{:?}` and error messages must not carry private keys (#286).
//!
//! Debug output and error text are how values reach logs and panic messages,
//! so neither may print an xprv, a WIF or raw private key bytes.

use chain_gang::network::Network;
use chain_gang::wallet::base58_checksum::{decode_base58_checksum, encode_base58_checksum};
use chain_gang::wallet::{master_extended_key_from_seed, ExtendedKey, HdWallet, Wallet};

/// BIP-32 test vector 1's seed.
const SEED: &str = "000102030405060708090a0b0c0d0e0f";

fn master() -> ExtendedKey {
    master_extended_key_from_seed(Network::BSV_Mainnet, &hex::decode(SEED).unwrap()).unwrap()
}

/// A testnet WIF for a compressed key, built here so the test owns it.
fn wif() -> (String, [u8; 32]) {
    let secret = [0x42u8; 32];
    let mut payload = vec![0xef];
    payload.extend_from_slice(&secret);
    payload.push(0x01);
    (encode_base58_checksum(&payload), secret)
}

/// Fails if `text` contains `secret`, or any 16-character run of it.
fn assert_no_secret(text: &str, secret: &str, what: &str) {
    let chars: Vec<char> = secret.chars().collect();
    for run in chars.windows(16) {
        let run: String = run.iter().collect();
        assert!(
            !text.contains(&run),
            "{what} leaks part of the secret: {text}"
        );
    }
}

#[test]
fn private_extended_key_debug_is_redacted() {
    let xprv = master();
    let encoded = xprv.encode();
    assert!(encoded.starts_with("xprv"));
    let debug = format!("{xprv:?}");
    assert_no_secret(&debug, &encoded, "ExtendedKey Debug");
    assert_no_secret(
        &debug,
        &hex::encode(xprv.private_key().unwrap()),
        "ExtendedKey Debug",
    );
    assert!(debug.contains("<redacted>"), "{debug}");
    assert!(debug.contains("Private"), "{debug}");
}

#[test]
fn public_extended_key_debug_still_prints_the_xpub() {
    let xpub = master().extended_public_key().unwrap();
    assert_eq!(format!("{xpub:?}"), xpub.encode());
}

#[test]
fn hd_wallet_debug_does_not_print_the_master_xprv() {
    let wallet = HdWallet::from_seed(Network::BSV_Mainnet, &hex::decode(SEED).unwrap()).unwrap();
    let debug = format!("{wallet:?}");
    assert_no_secret(&debug, &wallet.master().encode(), "HdWallet Debug");
}

#[test]
fn wallet_debug_does_not_print_the_private_key() {
    let (wif, secret) = wif();
    let wallet = Wallet::from_wif(&wif).unwrap();
    let debug = format!("{wallet:?}");
    assert_no_secret(&debug, &wif, "Wallet Debug");
    assert_no_secret(&debug, &hex::encode(secret), "Wallet Debug");
}

#[test]
fn base58check_errors_do_not_echo_the_input() {
    let (wif, _) = wif();

    // Bad checksum: change the last character to another valid one.
    let mut bad_checksum = wif.clone();
    let last = bad_checksum.pop().unwrap();
    bad_checksum.push(if last == '2' { '3' } else { '2' });
    // Invalid character in the middle of the key.
    let mut bad_char = wif.clone();
    bad_char.replace_range(20..21, "0");

    for input in [&bad_checksum, &bad_char] {
        let err = decode_base58_checksum(input).unwrap_err().to_string();
        assert_no_secret(&err, &wif, "decode_base58_checksum error");
        let err = Wallet::from_wif(input).unwrap_err().to_string();
        assert_no_secret(&err, &wif, "Wallet::from_wif error");
    }
}

#[test]
fn extended_key_decode_errors_do_not_echo_the_input() {
    let encoded = master().encode();
    let mut bad_char = encoded.clone();
    bad_char.replace_range(40..41, "0");
    let err = ExtendedKey::decode(&bad_char).unwrap_err().to_string();
    assert_no_secret(&err, &encoded, "ExtendedKey::decode error");
}
