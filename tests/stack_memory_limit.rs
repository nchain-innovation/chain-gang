//! Transaction validation applies the node's stack memory limit (#298): 100 MB
//! by default in policy mode, none by default in consensus mode, none before
//! Genesis, and either can be set through the validation context.

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::{op_codes::*, Script};
use chain_gang::util::Hash256;
use linked_hash_map::LinkedHashMap;
use std::collections::{HashMap, HashSet};

/// `OP_0 <size> OP_NUM2BIN OP_DROP OP_1`: one item of `size` bytes, which
/// uses `size + 32` bytes of stack memory
fn lock_making(size: u32) -> Script {
    let mut script = Script::new();
    script.append(OP_0);
    // The size, minimally encoded: policy mode requires it
    let mut bytes = size.to_le_bytes().to_vec();
    while bytes.len() > 1 && bytes[bytes.len() - 1] == 0 && bytes[bytes.len() - 2] & 0x80 == 0 {
        bytes.pop();
    }
    script.append(OP_PUSH + bytes.len() as u8);
    script.append_slice(&bytes);
    script.0.extend([OP_NUM2BIN, OP_DROP, OP_1]);
    script
}

fn point() -> OutPoint {
    OutPoint {
        hash: Hash256([7; 32]),
        index: 0,
    }
}

fn spend(size: u32) -> (Tx, LinkedHashMap<OutPoint, TxOut>) {
    let utxos = LinkedHashMap::from_iter([(
        point(),
        TxOut {
            satoshis: 1000,
            lock_script: lock_making(size),
        },
    )]);
    let tx = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: point(),
            unlock_script: Script::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 900,
            lock_script: Script(vec![OP_1]),
        }],
        lock_time: 0,
    };
    (tx, utxos)
}

fn validate_with(
    size: u32,
    consensus_only: bool,
    policy: Option<u64>,
    consensus: Option<u64>,
) -> Result<(), String> {
    let (tx, utxos) = spend(size);
    let heights = HashMap::from([(point(), 50)]);
    let context = ChronicleValidationContext::new(200, 100, &heights, None)
        .with_stack_memory_limits(policy, consensus);
    tx.validate_with_chronicle_context(
        true,
        true,
        &utxos,
        &HashSet::new(),
        &context,
        consensus_only,
    )
    .map_err(|e| e.to_string())
}

fn is_memory_error(result: &Result<(), String>) -> bool {
    result
        .as_ref()
        .is_err_and(|e| e.contains("Stack memory usage"))
}

#[test]
fn policy_default_is_100_mb() {
    let (tx, utxos) = spend(100_000_000 - 32);
    assert!(tx.validate(true, true, &utxos, &HashSet::new()).is_ok());
    let (tx, utxos) = spend(100_000_000 - 31);
    let result = tx
        .validate(true, true, &utxos, &HashSet::new())
        .map_err(|e| e.to_string());
    assert!(is_memory_error(&result), "{result:?}");
    // Consensus mode has no limit by default
    assert!(tx
        .validate_consensus(true, true, &utxos, &HashSet::new())
        .is_ok());
}

#[test]
fn limits_are_set_through_the_context() {
    // A 1000-byte item uses 1032 bytes
    assert!(validate_with(1000, false, Some(1032), None).is_ok());
    assert!(is_memory_error(&validate_with(
        1000,
        false,
        Some(1031),
        None
    )));
    // The policy limit applies only in policy mode
    assert!(validate_with(1000, true, Some(10), None).is_ok());
    assert!(validate_with(1000, true, None, Some(1032)).is_ok());
    assert!(is_memory_error(&validate_with(
        1000,
        true,
        None,
        Some(1031)
    )));
    // A policy limit above the default loosens it, as the node's
    // `-maxstackmemoryusagepolicy` does
    let big = 100_000_000;
    assert!(is_memory_error(&validate_with(big, false, None, None)));
    assert!(validate_with(big, false, Some(200_000_000), None).is_ok());
}

#[test]
fn policy_limit_is_capped_at_consensus() {
    // The node refuses a policy limit above the consensus limit, so policy
    // mode never accepts what consensus mode rejects
    assert!(is_memory_error(&validate_with(
        1000,
        false,
        None,
        Some(1031)
    )));
    assert!(is_memory_error(&validate_with(
        1000,
        false,
        Some(5000),
        Some(1031)
    )));
    assert!(validate_with(1000, false, Some(5000), Some(1032)).is_ok());
    assert!(validate_with(1000, false, None, Some(1032)).is_ok());
}

#[test]
fn zero_is_no_limit() {
    // As the node's -maxstackmemoryusage* settings
    let big = 100_000_000;
    assert!(validate_with(big, false, Some(0), None).is_ok());
    assert!(validate_with(big, false, Some(0), Some(0)).is_ok());
    assert!(validate_with(1000, true, None, Some(0)).is_ok());
    // A consensus limit of 0 does not cap the policy limit at 0
    assert!(validate_with(1000, false, Some(1032), Some(0)).is_ok());
    assert!(is_memory_error(&validate_with(
        1000,
        false,
        Some(1031),
        Some(0)
    )));
}

#[test]
fn no_limit_before_genesis() {
    // A pre-Genesis output runs under pre-Genesis rules, where NUM2BIN is
    // capped at 520 bytes anyway, and the node has no memory limit
    let (tx, utxos) = spend(520);
    let pregenesis = HashSet::from([point()]);
    let heights = HashMap::from([(point(), 50)]);
    let context = ChronicleValidationContext::new(200, 100, &heights, None)
        .with_stack_memory_limits(Some(1), Some(1));
    for consensus_only in [false, true] {
        let result = tx.validate_with_chronicle_context(
            true,
            true,
            &utxos,
            &pregenesis,
            &context,
            consensus_only,
        );
        assert!(result.is_ok(), "{result:?}");
    }
}
