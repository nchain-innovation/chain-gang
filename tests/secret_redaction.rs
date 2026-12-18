//! `{:?}` and error messages must not carry private keys (#286).
//!
//! Debug output and error text are how values reach logs and panic messages,
//! so neither may print an xprv, a WIF or raw private key bytes.

use chain_gang::address::addr_decode;
use chain_gang::network::Network;
use chain_gang::wallet::base58_checksum::{decode_base58_checksum, encode_base58_checksum};
use chain_gang::wallet::{
    load_wordlist, master_extended_key_from_seed, mnemonic_decode, mnemonic_parse, ExtendedKey,
    HdWallet, Wallet, Wordlist,
};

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
    assert_eq!(format!("{xpub:?}"), xpub.encode().as_str());
}

#[test]
fn unknown_version_extended_key_debug_is_redacted() {
    // The xprv's bytes behind a version this crate does not recognise.
    let mut key = master();
    let encoded = key.encode();
    key.0[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(key.key_type().is_err());
    let debug = format!("{key:?}");
    assert_no_secret(&debug, &key.encode(), "ExtendedKey Debug");
    assert_no_secret(&debug, &encoded, "ExtendedKey Debug");
    assert_no_secret(&debug, &hex::encode(&key.0[46..]), "ExtendedKey Debug");
    assert!(debug.contains("<redacted>"), "{debug}");
}

#[test]
fn public_version_with_private_key_bytes_debug_is_redacted() {
    // An xpub version with `0x00 || private key` in the key field. `decode`
    // rejects such a string, but `new_public_key` still builds the value.
    let xprv = master();
    let key = ExtendedKey::new_public_key(
        Network::BSV_Mainnet,
        0,
        &[0; 4],
        0,
        &*xprv.chain_code(),
        &xprv.0[45..],
    )
    .unwrap();
    let debug = format!("{key:?}");
    assert_no_secret(&debug, &key.encode(), "ExtendedKey Debug");
    assert_no_secret(
        &debug,
        &hex::encode(xprv.private_key().unwrap()),
        "ExtendedKey Debug",
    );
    assert!(debug.contains("<redacted>"), "{debug}");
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
fn base58check_checksum_error_is_a_fixed_message() {
    // The run-based check above can't see 4 bytes, so pin the whole message:
    // neither checksum may be printed, since one is derived from the key.
    let (wif, _) = wif();
    let mut bad_checksum = wif.clone();
    let last = bad_checksum.pop().unwrap();
    bad_checksum.push(if last == '2' { '3' } else { '2' });
    assert_eq!(
        decode_base58_checksum(&bad_checksum)
            .unwrap_err()
            .to_string(),
        "A provided data is not valid `Base58Check checksum does not match the decoded value.`"
    );
}

#[test]
fn addr_decode_errors_do_not_echo_the_input() {
    // A WIF passed to an address parser by mistake.
    let (wif, _) = wif();
    let mut bad_checksum = wif.clone();
    let last = bad_checksum.pop().unwrap();
    bad_checksum.push(if last == '2' { '3' } else { '2' });
    assert_eq!(
        addr_decode(&bad_checksum, Network::BSV_Testnet)
            .unwrap_err()
            .to_string(),
        "A provided data is not valid `Base58 address checksum does not match.`"
    );

    let mut bad_char = wif.clone();
    bad_char.replace_range(10..11, "O");
    let err = addr_decode(&bad_char, Network::BSV_Testnet)
        .unwrap_err()
        .to_string();
    assert!(!err.contains('O'), "error quotes the bad character: {err}");
    assert!(err.contains("position 10"), "{err}");
}

#[test]
fn extended_key_decode_errors_do_not_echo_the_input() {
    let encoded = master().encode();
    let mut bad_char = encoded.clone();
    bad_char.replace_range(40..41, "0");
    let err = ExtendedKey::decode(&bad_char).unwrap_err().to_string();
    assert_no_secret(&err, &encoded, "ExtendedKey::decode error");
}

#[test]
fn base58_errors_do_not_quote_the_invalid_character() {
    // bs58's own error names the character it rejected. In a WIF or xprv
    // that is usually a mistyped key character, so it must not be echoed.
    // 'O' is not in the Base58 alphabet and does not occur in the messages.
    let (wif, _) = wif();
    let mut bad_wif = wif.clone();
    bad_wif.replace_range(20..21, "O");
    let encoded = master().encode();
    let mut bad_xprv = encoded.clone();
    bad_xprv.replace_range(40..41, "O");

    for err in [
        decode_base58_checksum(&bad_wif).unwrap_err().to_string(),
        Wallet::from_wif(&bad_wif).unwrap_err().to_string(),
        ExtendedKey::decode(&bad_xprv).unwrap_err().to_string(),
    ] {
        assert!(!err.contains('O'), "error quotes the bad character: {err}");
    }
}

#[test]
fn mnemonic_errors_do_not_echo_the_word() {
    let word_list = load_wordlist(Wordlist::English);
    // BIP-39's all-"abandon" vector, with word 3 misspelt.
    let mut words = vec!["abandon"; 11];
    words.push("about");
    words[2] = "abandn";
    let mnemonic = words.join(" ");

    let err = mnemonic_decode(&mnemonic_parse(&mnemonic), &word_list)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("abandn"), "error echoes the word: {err}");
    assert!(err.contains('3'), "error should give the position: {err}");

    let err = HdWallet::from_mnemonic(Network::BSV_Mainnet, &mnemonic, "", &word_list)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("abandn"), "error echoes the word: {err}");
}
