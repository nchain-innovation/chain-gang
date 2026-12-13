//! A WIF's compression flag decides the public key, and so the address (#276).
//!
//! The node (`CBitcoinSecret` in base58.cpp, bitcoin-sv v1.2.3) accepts a
//! payload after the version byte of 32 bytes (uncompressed) or 33 ending in
//! 0x01 (compressed), and the key's public key is serialised to match: 65
//! bytes or 33. chain-gang parsed the flag and dropped it, so an uncompressed
//! WIF gave the compressed key's address and could not sign for its coins.
//! It also accepted payloads of 24 to 31 bytes, left-padding them into a
//! different key.

use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::Script;
use chain_gang::transaction::p2pkh::create_unlock_script;
use chain_gang::transaction::sighash::{SIGHASH_ALL, SIGHASH_FORKID};
use chain_gang::util::{hash160, sha256d, Hash256};
use chain_gang::wallet::wallet::{decode_wif, p2pkh_script, wif_to_network_and_private_key};
use chain_gang::wallet::Wallet;
use linked_hash_map::LinkedHashMap;
use std::collections::HashSet;

// Private key 1 in both WIF forms, and its two addresses
const KEY1_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const KEY1_UNCOMPRESSED: &str = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";
const KEY1_COMPRESSED_ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
const KEY1_UNCOMPRESSED_ADDRESS: &str = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm";
/// The generator point G, uncompressed
const G_UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

#[test]
fn uncompressed_wif_gives_the_uncompressed_address() {
    let w = Wallet::from_wif(KEY1_UNCOMPRESSED).unwrap();
    assert_eq!(w.get_address().unwrap(), KEY1_UNCOMPRESSED_ADDRESS);
    assert!(!w.compressed);
    assert_eq!(hex::encode(w.public_key_bytes()), G_UNCOMPRESSED);
    assert_eq!(
        w.get_locking_script(),
        p2pkh_script(&hash160(&hex::decode(G_UNCOMPRESSED).unwrap()).0)
    );
}

#[test]
fn compressed_wif_is_unchanged() {
    let w = Wallet::from_wif(KEY1_COMPRESSED).unwrap();
    assert_eq!(w.get_address().unwrap(), KEY1_COMPRESSED_ADDRESS);
    assert!(w.compressed);
    assert_eq!(w.public_key_bytes(), w.public_key_serialize().to_vec());
}

/// Signs a spend of an output locked to `wallet`'s own address and checks
/// the transaction validates.
fn sign_and_validate(wallet: &Wallet) -> Result<(), chain_gang::util::ChainGangError> {
    let funding = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([3; 32]),
                index: 0,
            },
            unlock_script: Script::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 1_000,
            lock_script: wallet.get_locking_script(),
        }],
        lock_time: 0,
    };
    let mut spend = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: funding.hash(),
                index: 0,
            },
            unlock_script: Script::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 900,
            lock_script: wallet.get_locking_script(),
        }],
        lock_time: 0,
    };
    wallet.sign_tx_input(&funding, &mut spend, 0, SIGHASH_ALL | SIGHASH_FORKID)?;
    let mut utxos = LinkedHashMap::new();
    utxos.insert(
        spend.inputs[0].prev_output.clone(),
        funding.outputs[0].clone(),
    );
    spend.validate(true, true, &utxos, &HashSet::new())
}

#[test]
fn an_uncompressed_wallet_can_spend_from_its_own_address() {
    let w = Wallet::from_wif(KEY1_UNCOMPRESSED).unwrap();
    sign_and_validate(&w).unwrap();
}

#[test]
fn a_compressed_wallet_can_spend_from_its_own_address() {
    sign_and_validate(&Wallet::from_wif(KEY1_COMPRESSED).unwrap()).unwrap();
}

/// Base58Check of `version` followed by `payload`.
fn wif_from_payload(version: u8, payload: &[u8]) -> String {
    let mut data = vec![version];
    data.extend_from_slice(payload);
    let check = sha256d(&data);
    data.extend_from_slice(&check.0[..4]);
    bs58::encode(data).into_string()
}

#[test]
fn only_32_byte_or_flagged_33_byte_payloads_are_keys() {
    let key = [0x11u8; 32];
    // 32 bytes: uncompressed
    let (_, k, compressed) = decode_wif(&wif_from_payload(0x80, &key)).unwrap();
    assert_eq!(k.to_bytes().as_slice(), key);
    assert!(!compressed);
    // 33 bytes ending in 0x01: compressed
    let mut flagged = key.to_vec();
    flagged.push(1);
    let (_, k, compressed) = decode_wif(&wif_from_payload(0x80, &flagged)).unwrap();
    assert_eq!(k.to_bytes().as_slice(), key);
    assert!(compressed);
    // Anything else is not a key, though it used to be left-padded into one
    for len in [0usize, 1, 24, 28, 31] {
        let wif = wif_from_payload(0x80, &key[..len]);
        assert!(decode_wif(&wif).is_err(), "{len}-byte payload accepted");
        assert!(
            wif_to_network_and_private_key(&wif).is_err(),
            "{len}-byte payload accepted"
        );
    }
    for last in [0u8, 2, 0xff] {
        let mut bad = key.to_vec();
        bad.push(last);
        assert!(
            decode_wif(&wif_from_payload(0x80, &bad)).is_err(),
            "33 bytes ending {last:#04x} accepted"
        );
    }
    let mut long = flagged.clone();
    long.push(1);
    assert!(decode_wif(&wif_from_payload(0x80, &long)).is_err());
}

#[test]
fn node_vectors_carry_the_compression_flag() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/base58_keys_valid.json");
    if !path.exists() {
        // Absent from the crates.io package; base58_vectors.rs decides
        // whether that is allowed.
        return;
    }
    let rows: Vec<Vec<serde_json::Value>> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut checked = 0;
    for row in rows.iter().filter(|r| r[2]["isPrivkey"].as_bool().unwrap()) {
        let wif = row[0].as_str().unwrap();
        let expected = row[2]["isCompressed"].as_bool().unwrap();
        let (_, _, compressed) = decode_wif(wif).unwrap();
        assert_eq!(compressed, expected, "{wif}");
        assert_eq!(
            Wallet::from_wif(wif).unwrap().public_key_bytes().len(),
            if expected { 33 } else { 65 }
        );
        checked += 1;
    }
    assert_eq!(checked, 24);
}

#[test]
fn new_and_extended_key_wallets_stay_compressed() {
    let w = Wallet::from_wif(KEY1_UNCOMPRESSED).unwrap();
    let rebuilt = Wallet::new(w.private_key.clone(), w.public_key, w.network);
    assert!(rebuilt.compressed);
    assert_eq!(rebuilt.get_address().unwrap(), KEY1_COMPRESSED_ADDRESS);
}

#[test]
fn create_unlock_script_takes_both_key_sizes() {
    for len in [33, 65] {
        let s = create_unlock_script(&[0; 71], &vec![2; len]);
        assert_eq!(s.0.len(), 1 + 71 + 1 + len, "{len}");
        assert_eq!(&s.0[s.0.len() - len..], &vec![2; len][..], "{len}");
    }
}

/// The parameter is `&[u8]` (it was `&[u8; 33]`), so the type no longer
/// checks the length; a debug assertion does.
#[test]
#[cfg(debug_assertions)]
fn create_unlock_script_rejects_other_key_sizes_in_debug_builds() {
    for len in [0, 32, 34, 64, 66] {
        let key = vec![2; len];
        let result = std::panic::catch_unwind(|| create_unlock_script(&[0; 71], &key));
        assert!(result.is_err(), "{len}");
    }
}
