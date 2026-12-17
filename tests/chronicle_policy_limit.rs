//! A numeric policy limit can tighten the consensus limit but not loosen it
//! (#246). The node's `-maxscriptnumlengthpolicy` is not capped, so this is a
//! deliberate difference: policy mode here never accepts what consensus
//! mode rejects.

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
use chain_gang::script::{op_codes::*, Script};
use chain_gang::util::Hash256;
use linked_hash_map::LinkedHashMap;
use std::collections::{HashMap, HashSet};

/// A minimally encoded number of `len` bytes, consumed by OP_1ADD
fn lock_with_number(len: usize) -> Script {
    let mut script = Script::new();
    script.append(OP_PUSHDATA4);
    script.append_slice(&(len as u32).to_le_bytes());
    script.0.extend(std::iter::repeat_n(0u8, len - 1));
    script.0.push(1);
    script.0.extend([OP_1ADD, OP_DROP, OP_1]);
    script
}

/// Validates a spend, in a block at 200, of a post-Genesis output created at
/// height 50, before Chronicle activates at 100
fn validate(
    number_len: usize,
    consensus_only: bool,
    policy_limit: Option<usize>,
) -> Result<(), String> {
    let point = OutPoint {
        hash: Hash256([9; 32]),
        index: 0,
    };
    let utxos = LinkedHashMap::from_iter([(
        point.clone(),
        TxOut {
            satoshis: 1000,
            lock_script: lock_with_number(number_len),
        },
    )]);
    let tx = Tx {
        version: 1,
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
    let heights = HashMap::from([(point, 50)]);
    // The scripts here are over the node's 500 kB script size policy (#312),
    // which would stop them before the number limits this tests: lift it to
    // the consensus limit
    let context = ChronicleValidationContext::new(200, 100, &heights, policy_limit)
        .with_script_size_policy_limit(Some(0));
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

#[test]
fn oversized_policy_limit_does_not_loosen_consensus() {
    let too_long = 1_000_000;
    for (consensus_only, policy_limit) in [
        (true, None),
        (false, None),
        (true, Some(64 * 1024 * 1024)),
        (false, Some(64 * 1024 * 1024)),
        (false, Some(usize::MAX)),
    ] {
        let result = validate(too_long, consensus_only, policy_limit);
        assert!(
            result.as_ref().is_err_and(|e| e.contains("750000")),
            "consensus_only {consensus_only}, limit {policy_limit:?}: {result:?}"
        );
    }
}

#[test]
fn smaller_policy_limit_still_applies() {
    let result = validate(700_000, false, Some(600_000));
    assert!(
        result.as_ref().is_err_and(|e| e.contains("600000")),
        "{result:?}"
    );
    assert_eq!(validate(700_000, true, Some(600_000)), Ok(()));
    assert_eq!(validate(700_000, false, None), Ok(()));
}
