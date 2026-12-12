//! A P2PKH spend whose signature is shorter than 71 bytes, as about one in 150
//! to 200 are: when `r` or `s` has a leading zero byte its DER encoding loses
//! a byte. The node accepts DER signatures of 9 to 73 bytes including the
//! sighash byte (`IsValidSignatureEncoding`). The `p2pkh` helpers accepted
//! 71 to 73 only, so they rejected a spend the interpreter accepts (#281).

use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::{op_codes::OP_1, Script};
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
