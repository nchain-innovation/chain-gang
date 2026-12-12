//! Summing input and output values must not overflow (#274).
//!
//! The totals were plain `i64` additions checked only at the end, so a
//! release build wrapped (two outputs of `i64::MAX` summed to -2 and a
//! 10-satoshi input "funded" them) and a debug build panicked. The node
//! range-checks each value and the running total after every addition:
//! `bad-txns-vout-toolarge` and `bad-txns-txouttotal-toolarge` in
//! `CheckTransactionCommon`, `bad-txns-inputvalues-outofrange` in
//! `CheckTxInputs` (validation.cpp, bitcoin-sv v1.2.3).

use chain_gang::messages::{Blocktxn, OutPoint, Tx, TxIn, TxOut, MAX_SATOSHIS};
use chain_gang::script::{op_codes::OP_1, Script};
use chain_gang::util::{ChainGangError, Hash256};
use linked_hash_map::LinkedHashMap;
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn outpoint(index: u32) -> OutPoint {
    OutPoint {
        hash: Hash256([9; 32]),
        index,
    }
}

fn output(satoshis: i64) -> TxOut {
    TxOut {
        satoshis,
        lock_script: Script(vec![OP_1]),
    }
}

/// A transaction spending one distinct outpoint per entry of `inputs`, each
/// holding that many satoshis, to `outputs`.
fn spend(inputs: &[i64], outputs: &[i64]) -> (Tx, LinkedHashMap<OutPoint, TxOut>) {
    let mut utxos = LinkedHashMap::new();
    let mut tx_inputs = Vec::new();
    for (i, &sats) in inputs.iter().enumerate() {
        let op = outpoint(i as u32);
        utxos.insert(op.clone(), output(sats));
        tx_inputs.push(TxIn {
            prev_output: op,
            unlock_script: Script::new(),
            sequence: u32::MAX,
        });
    }
    let tx = Tx {
        version: 1,
        inputs: tx_inputs,
        outputs: outputs.iter().map(|&s| output(s)).collect(),
        lock_time: 0,
    };
    (tx, utxos)
}

/// Runs `Tx::validate`, turning a panic into a test failure that says so.
fn validate(inputs: &[i64], outputs: &[i64]) -> Result<(), ChainGangError> {
    let (tx, utxos) = spend(inputs, outputs);
    let none = HashSet::new();
    catch_unwind(AssertUnwindSafe(|| tx.validate(true, true, &utxos, &none)))
        .expect("validate panicked")
}

fn bad_data(r: Result<(), ChainGangError>) -> String {
    match r {
        Err(ChainGangError::BadData(msg)) => msg,
        other => panic!("expected BadData, got {other:?}"),
    }
}

#[test]
fn outputs_that_overflow_i64_are_rejected_not_wrapped() {
    let msg = bad_data(validate(&[10], &[i64::MAX, i64::MAX]));
    assert!(msg.contains("bad-txns-vout-toolarge"), "{msg}");
}

#[test]
fn an_output_above_max_is_rejected_on_its_own() {
    let msg = bad_data(validate(&[MAX_SATOSHIS], &[MAX_SATOSHIS + 1]));
    assert!(msg.contains("bad-txns-vout-toolarge"), "{msg}");
}

#[test]
fn output_total_above_max_is_rejected() {
    // Each output is in range; their sum is not.
    let msg = bad_data(validate(&[MAX_SATOSHIS], &[MAX_SATOSHIS, 1]));
    assert!(msg.contains("bad-txns-txouttotal-toolarge"), "{msg}");
}

#[test]
fn inputs_that_overflow_i64_are_rejected_not_wrapped() {
    let msg = bad_data(validate(&[i64::MAX, i64::MAX], &[1]));
    assert!(msg.contains("bad-txns-inputvalues-outofrange"), "{msg}");
}

#[test]
fn input_total_above_max_is_rejected() {
    // Each input is in range; their sum is not.
    let msg = bad_data(validate(&[MAX_SATOSHIS, 1], &[1]));
    assert!(msg.contains("bad-txns-inputvalues-outofrange"), "{msg}");
}

#[test]
fn a_huge_output_after_a_small_one_is_rejected_on_its_own() {
    // The running total is in range when the huge value arrives, so only the
    // per-output check stops 1 + i64::MAX overflowing.
    let msg = bad_data(validate(&[10], &[1, i64::MAX]));
    assert!(msg.contains("bad-txns-vout-toolarge"), "{msg}");
}

#[test]
fn a_huge_input_after_a_small_one_is_rejected_on_its_own() {
    // As above: only the per-input check stops 1 + i64::MAX overflowing.
    let msg = bad_data(validate(&[1, i64::MAX], &[1]));
    assert!(msg.starts_with("Input value out of range"), "{msg}");
}

#[test]
fn a_missing_input_is_reported_before_an_out_of_range_one() {
    // The node checks every input exists (`HaveInputs`) before any value.
    let (mut tx, utxos) = spend(&[i64::MAX, 1], &[1]);
    tx.inputs[1].prev_output = outpoint(99);
    let none = HashSet::new();
    let r = catch_unwind(AssertUnwindSafe(|| tx.validate(true, true, &utxos, &none)))
        .expect("validate panicked");
    assert_eq!(bad_data(r), "utxo not found");
}

#[test]
fn values_at_max_are_accepted() {
    validate(&[MAX_SATOSHIS], &[MAX_SATOSHIS]).unwrap();
    validate(&[MAX_SATOSHIS - 1, 1], &[MAX_SATOSHIS - 1, 1]).unwrap();
}

#[test]
fn blocktxn_outputs_that_overflow_i64_are_rejected() {
    let (tx, _) = spend(&[10], &[i64::MAX, i64::MAX]);
    let msg = Blocktxn {
        blockhash: Hash256([0; 32]),
        transactions: vec![tx],
    };
    let r = catch_unwind(AssertUnwindSafe(|| msg.validate())).expect("validate panicked");
    let msg = bad_data(r);
    assert!(msg.contains("bad-txns-vout-toolarge"), "{msg}");
}
