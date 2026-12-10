//! The default policy for upgradable NOPs, when the caller does not choose.
//!
//! The node's standard (policy) flags include
//! `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS` and its mandatory (consensus)
//! flags do not. That one flag rejects NOP1, NOP9, NOP10, and CLTV and CSV
//! run as NOPs, as it does the restored opcodes on a pre-Chronicle output.

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::{op_codes::*, Script};
use chain_gang::util::{ChainGangError, Hash256};
use linked_hash_map::LinkedHashMap;
use std::collections::{HashMap, HashSet};

// NOP1, NOP9 and NOP10 (0xb0, 0xb8, 0xb9) are not exported by name.
const NOPS: [u8; 5] = [
    0xb0,
    0xb8,
    0xb9,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
];

fn spend(opcode: u8, version: u32) -> (Tx, LinkedHashMap<OutPoint, TxOut>, OutPoint) {
    let point = OutPoint {
        hash: Hash256([7; 32]),
        index: 0,
    };
    let utxos = LinkedHashMap::from_iter([(
        point.clone(),
        TxOut {
            satoshis: 1000,
            lock_script: Script(vec![OP_1, opcode]),
        },
    )]);
    let tx = Tx {
        version,
        inputs: vec![TxIn {
            prev_output: point.clone(),
            unlock_script: Script::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 900,
            lock_script: Script(vec![OP_1]),
        }],
        lock_time: 0,
    };
    (tx, utxos, point)
}

fn is_discouraged(result: &Result<(), ChainGangError>) -> bool {
    matches!(result, Err(ChainGangError::ScriptError(m)) if m == "discouraged upgradeable NOP")
}

#[test]
fn policy_rejects_upgradable_nops_by_default() {
    let none = HashSet::new();
    for opcode in NOPS {
        for version in [1, 2] {
            let (tx, utxos, _) = spend(opcode, version);
            let what = format!("opcode {opcode:#x}, version {version}");

            let policy = tx.validate(true, true, &utxos, &none);
            assert!(is_discouraged(&policy), "{what}: {policy:?}");

            let consensus = tx.validate_consensus(true, true, &utxos, &none);
            assert!(consensus.is_ok(), "{what}: {consensus:?}");

            // An explicit choice still wins, either way round.
            let off = tx.validate_with_nop_policy(true, true, &utxos, &none, false, false);
            assert!(off.is_ok(), "{what}: {off:?}");
            let on = tx.validate_with_nop_policy(true, true, &utxos, &none, true, true);
            assert!(is_discouraged(&on), "{what}: {on:?}");
        }
    }
}

#[test]
fn height_context_follows_the_same_default() {
    let none = HashSet::new();
    for opcode in NOPS {
        for (output_height, version) in [(150, 1), (250, 1), (250, 2)] {
            let (tx, utxos, point) = spend(opcode, version);
            let heights = HashMap::from([(point, output_height)]);
            let context = ChronicleValidationContext::new(300, 200, &heights, None);
            let what =
                format!("opcode {opcode:#x}, output height {output_height}, version {version}");

            let policy =
                tx.validate_with_chronicle_context(true, true, &utxos, &none, &context, false);
            assert!(is_discouraged(&policy), "{what}: {policy:?}");

            let consensus =
                tx.validate_with_chronicle_context(true, true, &utxos, &none, &context, true);
            assert!(consensus.is_ok(), "{what}: {consensus:?}");
        }
    }
}
