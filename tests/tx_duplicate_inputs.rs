//! A transaction may not spend the same outpoint twice (#273).
//!
//! Inputs' values are summed per input, so a repeated outpoint was counted
//! once per input and could fund twice its value. The node rejects it in
//! `CheckTransaction` as `bad-txns-inputs-duplicate`, in consensus and policy.

use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::{op_codes::OP_1, Script};
use chain_gang::util::{ChainGangError, Hash256};
use linked_hash_map::LinkedHashMap;
use std::collections::HashSet;

fn outpoint(index: u32) -> OutPoint {
    OutPoint {
        hash: Hash256([9; 32]),
        index,
    }
}

fn input(prev_output: OutPoint) -> TxIn {
    TxIn {
        prev_output,
        unlock_script: Script::new(),
        sequence: u32::MAX,
    }
}

/// Every outpoint in `outpoints` holds 10 satoshis, spendable by an empty
/// unlocking script.
fn utxos(outpoints: &[OutPoint]) -> LinkedHashMap<OutPoint, TxOut> {
    outpoints
        .iter()
        .map(|op| {
            (
                op.clone(),
                TxOut {
                    satoshis: 10,
                    lock_script: Script(vec![OP_1]),
                },
            )
        })
        .collect()
}

fn tx(inputs: Vec<TxIn>, out: i64) -> Tx {
    Tx {
        version: 1,
        inputs,
        outputs: vec![TxOut {
            satoshis: out,
            lock_script: Script(vec![OP_1]),
        }],
        lock_time: 0,
    }
}

/// Runs both validation modes and returns their results.
fn validate(tx: &Tx, utxos: &LinkedHashMap<OutPoint, TxOut>) -> [Result<(), ChainGangError>; 2] {
    let none = HashSet::new();
    [
        tx.validate(true, true, utxos, &none),
        tx.validate_consensus(true, true, utxos, &none),
    ]
}

fn assert_duplicate(results: [Result<(), ChainGangError>; 2]) {
    for (mode, result) in ["policy", "consensus"].iter().zip(results) {
        match result {
            Err(ChainGangError::BadData(msg)) => {
                assert!(msg.contains("bad-txns-inputs-duplicate"), "{mode}: {msg}")
            }
            other => panic!("{mode}: expected a duplicate-input error, got {other:?}"),
        }
    }
}

/// The issue's reproduction: one 10-satoshi outpoint, spent twice, funding
/// 20 satoshis.
#[test]
fn duplicate_input_cannot_fund_twice_its_value() {
    let utxos = utxos(&[outpoint(0)]);
    let tx = tx(vec![input(outpoint(0)), input(outpoint(0))], 20);
    assert_duplicate(validate(&tx, &utxos));
}

/// The rule is structural: a repeated outpoint is rejected even when the
/// outputs would be covered by it once.
#[test]
fn duplicate_input_is_rejected_whatever_the_amounts() {
    let utxos = utxos(&[outpoint(0), outpoint(1)]);
    let tx = tx(
        vec![input(outpoint(0)), input(outpoint(1)), input(outpoint(0))],
        5,
    );
    assert_duplicate(validate(&tx, &utxos));
}

/// Different outputs of the same transaction are different outpoints.
#[test]
fn same_txid_with_different_indices_is_allowed() {
    let utxos = utxos(&[outpoint(0), outpoint(1)]);
    let tx = tx(vec![input(outpoint(0)), input(outpoint(1))], 20);
    for result in validate(&tx, &utxos) {
        result.unwrap();
    }
}

/// The null (coinbase) outpoint and a repeat are checked input by input, as
/// the node's `CheckRegularTransaction` does, so the first offending input
/// decides which error is reported.
#[test]
fn first_offending_input_decides_the_error() {
    let null = OutPoint {
        hash: chain_gang::messages::COINBASE_OUTPOINT_HASH,
        index: chain_gang::messages::COINBASE_OUTPOINT_INDEX,
    };
    let utxos = utxos(&[outpoint(0)]);

    // A repeat before the null outpoint: the node stops at the repeat.
    let tx_a = tx(
        vec![input(outpoint(0)), input(outpoint(0)), input(null.clone())],
        5,
    );
    assert_duplicate(validate(&tx_a, &utxos));

    // The null outpoint before any repeat, whether of itself or of another
    // outpoint: the node reports the null outpoint (bad-txns-prevout-null),
    // here "Unexpected coinbase".
    for inputs in [
        vec![input(null.clone()), input(null.clone())],
        vec![input(outpoint(0)), input(null.clone()), input(outpoint(0))],
    ] {
        for (mode, result) in ["policy", "consensus"]
            .iter()
            .zip(validate(&tx(inputs.clone(), 5), &utxos))
        {
            match result {
                Err(ChainGangError::BadData(msg)) => {
                    assert_eq!(msg, "Unexpected coinbase", "{mode}")
                }
                other => panic!("{mode}: expected Unexpected coinbase, got {other:?}"),
            }
        }
    }
}
