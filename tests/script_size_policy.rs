//! Transaction validation applies the node's script size policy (#312):
//! 500 kB by default in policy mode after Genesis, the consensus limit in
//! consensus mode, and a limit set through the validation context.

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::{op_codes::*, Script, DEFAULT_MAX_SCRIPT_SIZE_POLICY};
use chain_gang::util::Hash256;
use linked_hash_map::LinkedHashMap;
use std::collections::{HashMap, HashSet};

/// A script of exactly `size` bytes that leaves 1: `OP_1 OP_RETURN` and
/// padding, which after Genesis ends the script at the `OP_RETURN`
fn script_of(size: usize) -> Script {
    let mut script = vec![OP_1, OP_RETURN];
    script.resize(size, 0);
    Script(script)
}

fn point() -> OutPoint {
    OutPoint {
        hash: Hash256([7; 32]),
        index: 0,
    }
}

/// Spends an output locked by a script of `lock_size` bytes with an
/// unlocking script of `unlock_size` bytes (or none)
fn validate(
    lock_size: usize,
    unlock_size: Option<usize>,
    consensus_only: bool,
    policy: Option<u64>,
    pregenesis: bool,
) -> Result<(), String> {
    let lock_script = match unlock_size {
        // The unlocking script leaves its push, which the lock drops
        Some(_) => Script(vec![OP_DROP, OP_1]),
        None => script_of(lock_size),
    };
    let unlock_script = match unlock_size {
        // One minimal push of size - 5 bytes
        Some(size) => {
            let mut s = vec![OP_PUSHDATA4];
            s.extend(((size - 5) as u32).to_le_bytes());
            s.resize(size, 0);
            Script(s)
        }
        None => Script::new(),
    };
    let utxos = LinkedHashMap::from_iter([(
        point(),
        TxOut {
            satoshis: 1000,
            lock_script,
        },
    )]);
    let tx = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: point(),
            unlock_script,
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            satoshis: 900,
            lock_script: Script(vec![OP_1]),
        }],
        lock_time: 0,
    };
    let heights = HashMap::from([(point(), 50)]);
    let context = ChronicleValidationContext::new(200, 100, &heights, None)
        .with_script_size_policy_limit(policy);
    let pregenesis_outputs = if pregenesis {
        HashSet::from([point()])
    } else {
        HashSet::new()
    };
    tx.validate_with_chronicle_context(
        true,
        true,
        &utxos,
        &pregenesis_outputs,
        &context,
        consensus_only,
    )
    .map_err(|e| e.to_string())
}

fn is_size_error(result: &Result<(), String>) -> bool {
    matches!(result, Err(e) if e.contains("SCRIPT_ERR_SCRIPT_SIZE"))
}

const LIMIT: usize = DEFAULT_MAX_SCRIPT_SIZE_POLICY as usize;

#[test]
fn policy_mode_limits_a_script_to_500_kb() {
    validate(LIMIT, None, false, None, false).unwrap();
    assert!(is_size_error(&validate(
        LIMIT + 1,
        None,
        false,
        None,
        false
    )));
}

#[test]
fn the_unlocking_script_is_limited_too() {
    validate(0, Some(LIMIT), false, None, false).unwrap();
    assert!(is_size_error(&validate(
        0,
        Some(LIMIT + 1),
        false,
        None,
        false
    )));
}

#[test]
fn consensus_mode_is_not_limited_by_policy() {
    validate(LIMIT + 1, None, true, None, false).unwrap();
    // Nor by a policy setting
    validate(LIMIT + 1, None, true, Some(100), false).unwrap();
}

#[test]
fn the_policy_limit_can_be_set() {
    // Higher
    validate(LIMIT + 1, None, false, Some(LIMIT as u64 + 1), false).unwrap();
    // Lower
    validate(1000, None, false, Some(1000), false).unwrap();
    assert!(is_size_error(&validate(
        1001,
        None,
        false,
        Some(1000),
        false
    )));
    // 0 is the consensus limit, as the node reads -maxscriptsizepolicy
    validate(LIMIT + 1, None, false, Some(0), false).unwrap();
}

#[test]
fn before_genesis_the_limit_is_10000_bytes_in_both_modes() {
    // A pre-Genesis output's lock script over 10,000 bytes fails in either
    // mode, whatever the policy setting. (The script itself fails anyway
    // before Genesis, at its OP_RETURN, but the size is checked first.)
    for consensus in [false, true] {
        let r = validate(10_001, None, consensus, Some(0), true);
        assert!(
            matches!(&r, Err(e) if e.contains("pre-Genesis limit of 10000")),
            "{consensus}: {r:?}"
        );
        let r = validate(10_000, None, consensus, Some(1000), true);
        assert!(
            matches!(&r, Err(e) if !e.contains("limit")),
            "{consensus}: {r:?}"
        );
    }
}
