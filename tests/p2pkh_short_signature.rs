//! P2PKH spends the `p2pkh` helpers rejected though the interpreter accepts
//! them (#281).
//!
//! - A signature shorter than 71 bytes, as about 1 in 270 are (73 of 20,000
//!   with this key): when `r` or `s` has a leading zero byte its DER encoding
//!   loses a byte. The node accepts DER signatures of 9 to 73 bytes including
//!   the sighash byte (`IsValidSignatureEncoding`); the helpers took 71 to 73.
//! - A signature pushed with `OP_PUSHDATA1`, which the node's policy allows in
//!   a version-2 transaction after Chronicle; the helpers took direct pushes.

use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::{
    op_codes::{OP_1, OP_PUSHDATA1},
    Script,
};
use chain_gang::transaction::p2pkh::{
    check_unlock_script, check_unlock_script_addr, extract_pubkey,
};
use chain_gang::transaction::sighash::{SIGHASH_ALL, SIGHASH_FORKID};
use chain_gang::util::Hash256;
use chain_gang::wallet::Wallet;
use linked_hash_map::LinkedHashMap;
use std::collections::HashSet;

#[test]
fn p2pkh_helpers_accept_a_short_signature() {
    // Private key 1.
    let wallet = Wallet::from_wif("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn").unwrap();
    let pubkey = wallet.public_key_serialize();
    let funding = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([5; 32]),
                index: 0,
            },
            unlock_script: Script::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 100_000,
            lock_script: wallet.get_locking_script(),
        }],
        lock_time: 0,
    };
    let mut utxos = LinkedHashMap::new();
    utxos.insert(
        OutPoint {
            hash: funding.hash(),
            index: 0,
        },
        funding.outputs[0].clone(),
    );

    // Signing is deterministic (RFC 6979), so this finds the same spend every
    // run: vary the output amount until the signature comes out short.
    let spend = (1000..21_000)
        .map(|amount| {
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
                    satoshis: amount,
                    lock_script: Script(vec![OP_1]),
                }],
                lock_time: 0,
            };
            wallet
                .sign_tx_input(&funding, &mut spend, 0, SIGHASH_ALL | SIGHASH_FORKID)
                .unwrap();
            spend
        })
        .find(|spend| (spend.inputs[0].unlock_script.0[0] as usize) < 71)
        .expect("no short signature in 20,000 amounts");
    let unlock = &spend.inputs[0].unlock_script.0;

    spend.validate(true, true, &utxos, &HashSet::new()).unwrap();
    assert!(check_unlock_script(unlock), "{} byte signature", unlock[0]);
    assert!(check_unlock_script_addr(&pubkey, unlock));
    assert_eq!(extract_pubkey(unlock).unwrap(), pubkey);
}

/// After Chronicle the node's policy does not require minimal pushes in a
/// version-2 transaction, so a standard P2PKH spend may push its signature
/// with OP_PUSHDATA1. The helpers took only direct pushes (#281).
#[test]
fn p2pkh_helpers_accept_a_pushdata_signature() {
    let wallet = Wallet::from_wif("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn").unwrap();
    let pubkey = wallet.public_key_serialize();
    let funding = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([5; 32]),
                index: 0,
            },
            unlock_script: Script::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 100_000,
            lock_script: wallet.get_locking_script(),
        }],
        lock_time: 0,
    };
    let mut utxos = LinkedHashMap::new();
    utxos.insert(
        OutPoint {
            hash: funding.hash(),
            index: 0,
        },
        funding.outputs[0].clone(),
    );
    let mut spend = Tx {
        version: 2,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: funding.hash(),
                index: 0,
            },
            unlock_script: Script::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 1000,
            lock_script: Script(vec![OP_1]),
        }],
        lock_time: 0,
    };
    wallet
        .sign_tx_input(&funding, &mut spend, 0, SIGHASH_ALL | SIGHASH_FORKID)
        .unwrap();
    let direct = spend.inputs[0].unlock_script.0.clone();
    let mut unlock = vec![OP_PUSHDATA1];
    unlock.extend(&direct);
    spend.inputs[0].unlock_script = Script(unlock.clone());

    // Without spent-output heights, Tx::validate treats the output as
    // post-Chronicle: policy mode, relaxed malleability rules for version 2.
    spend.validate(true, true, &utxos, &HashSet::new()).unwrap();
    assert!(check_unlock_script(&unlock));
    assert!(check_unlock_script_addr(&pubkey, &unlock));
    assert_eq!(extract_pubkey(&unlock).unwrap(), pubkey);
}
