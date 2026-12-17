//! Coinbase maturity and BIP68 sequence locks in `Block::validate_with_coins`
//! (#311). Both need what the node's UTXO set records about each spent
//! output: the height it was created at and whether it came from a coinbase.
//!
//! Reject reasons in brackets are the node's (bitcoin-sv v1.2.3
//! `src/validation.cpp`: `CheckTxInputs` and `SequenceLocks`).

use std::collections::{HashMap, HashSet};

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{
    Block, BlockHeader, Coin, OutPoint, Tx, TxIn, TxOut, COINBASE_OUTPOINT_HASH,
    COINBASE_OUTPOINT_INDEX,
};
use chain_gang::network::Network;
use chain_gang::script::op_codes::OP_1;
use chain_gang::script::Script;
use chain_gang::util::Hash256;
use linked_hash_map::LinkedHashMap;

type Utxos = LinkedHashMap<OutPoint, TxOut>;
type Coins = HashMap<OutPoint, Coin>;

const SEQUENCE_FINAL: u32 = 0xffff_ffff;
const DISABLE: u32 = 1 << 31;
const TIME: u32 = 1 << 22;

/// Testnet is used for its pre-Genesis heights: CSV from 770,112, Genesis
/// from 1,344,302. Its proof-of-work limit is too hard to mine in a test,
/// so blocks go through `validate_unmined_with_coins`.
const TESTNET: Network = Network::BSV_Testnet;
const H: i32 = 800_000;

/// Mainnet past Genesis. Its transactions here carry no signatures, so
/// FORKID does not matter.
const MAINNET: Network = Network::BSV_Mainnet;
const AFTER_GENESIS: i32 = 700_000;

fn coinbase_at(height: i32) -> Tx {
    let mut script = Script::new();
    script.append_num(height).unwrap();
    script.append(OP_1);
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: COINBASE_OUTPOINT_HASH,
                index: COINBASE_OUTPOINT_INDEX,
            },
            unlock_script: script,
            sequence: SEQUENCE_FINAL,
        }],
        outputs: vec![TxOut {
            satoshis: 0,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    }
}

fn outpoint(tag: u8) -> OutPoint {
    OutPoint {
        hash: Hash256([tag; 32]),
        index: 0,
    }
}

/// A version `version` transaction spending the `OP_1` output tagged `tag`,
/// with `sequence`, after adding that output to `utxos`
fn spend(tag: u8, version: u32, sequence: u32, utxos: &mut Utxos) -> Tx {
    utxos.insert(
        outpoint(tag),
        TxOut {
            satoshis: 1000,
            lock_script: Script(vec![OP_1]),
        },
    );
    Tx {
        version,
        inputs: vec![TxIn {
            prev_output: outpoint(tag),
            unlock_script: Script::new(),
            sequence,
        }],
        outputs: vec![TxOut {
            satoshis: 900,
            lock_script: Script(vec![OP_1]),
        }],
        lock_time: 0,
    }
}

/// 12 headers 600 seconds apart, from 0. The median time past of the last
/// 11 (the parent's) is 3600; of the first 11 (the grandparent's) 3000.
fn history() -> Vec<BlockHeader> {
    (0..12)
        .map(|i| BlockHeader {
            timestamp: 600 * i,
            ..Default::default()
        })
        .collect()
}
const PARENT_MTP: u32 = 3600;

fn blk(height: i32, txns: Vec<Tx>) -> Block {
    let mut all = vec![coinbase_at(height)];
    all.extend(txns);
    let mut b = Block {
        header: BlockHeader {
            version: 4,
            timestamp: PARENT_MTP + 1,
            bits: 0x207fffff,
            ..Default::default()
        },
        txns: all,
    };
    b.header.merkle_root = b.merkle_root();
    b
}

fn check(
    net: Network,
    height: i32,
    txns: Vec<Tx>,
    utxos: &Utxos,
    coins: &Coins,
) -> Result<(), String> {
    blk(height, txns)
        .validate_unmined_with_coins(height, net, &history(), utxos, &HashSet::new(), coins, None)
        .map_err(|e| e.to_string())
}

fn assert_err(result: Result<(), String>, reason: &str) {
    match result {
        Err(e) if e.contains(reason) => {}
        other => panic!("expected {reason}, got {other:?}"),
    }
}

// --- Coinbase maturity (CheckTxInputs) ---

#[test]
fn a_coinbase_output_matures_after_100_blocks() {
    for (created, ok) in [(H - 100, true), (H - 99, false), (H - 1, false)] {
        let mut utxos = Utxos::new();
        let tx = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
        let coins = Coins::from([(outpoint(1), Coin::new(created, true))]);
        let r = check(TESTNET, H, vec![tx], &utxos, &coins);
        if ok {
            r.unwrap_or_else(|e| panic!("created at {created}: {e}"));
        } else {
            assert_err(r, "bad-txns-premature-spend-of-coinbase");
        }
    }
}

#[test]
fn other_outputs_may_be_spent_in_the_next_block() {
    let mut utxos = Utxos::new();
    let tx = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(H - 1, false))]);
    check(TESTNET, H, vec![tx], &utxos, &coins).unwrap();
}

#[test]
fn coinbase_maturity_applies_after_genesis_too() {
    let mut utxos = Utxos::new();
    let tx = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(AFTER_GENESIS - 99, true))]);
    assert_err(
        check(MAINNET, AFTER_GENESIS, vec![tx], &utxos, &coins),
        "bad-txns-premature-spend-of-coinbase",
    );
}

#[test]
fn every_spent_output_needs_a_coin() {
    let mut utxos = Utxos::new();
    let tx = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
    assert_err(
        check(TESTNET, H, vec![tx], &utxos, &Coins::new()),
        "No coin",
    );
}

#[test]
fn a_coin_cannot_come_from_a_later_block() {
    let mut utxos = Utxos::new();
    let tx = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(H + 1, false))]);
    assert_err(
        check(TESTNET, H, vec![tx], &utxos, &coins),
        "created at height",
    );
}

/// A negative height is refused, rather than overflowing the depth and
/// median time calculations (i32::MIN)
#[test]
fn a_coin_cannot_have_a_negative_height() {
    for height in [-1, i32::MIN] {
        for coinbase in [false, true] {
            let mut utxos = Utxos::new();
            let tx = spend(1, 2, SEQUENCE_FINAL, &mut utxos);
            let coins = Coins::from([(outpoint(1), Coin::new(height, coinbase))]);
            assert_err(
                check(TESTNET, H, vec![tx], &utxos, &coins),
                "created at negative height",
            );
        }
    }
}

// --- BIP68 by height (SequenceLocks, bad-txns-nonfinal) ---

#[test]
fn a_height_lock_counts_blocks_since_the_output() {
    // A lock of 10 blocks on an output from block c is met from block c + 10
    for (created, ok) in [(H - 10, true), (H - 9, false)] {
        let mut utxos = Utxos::new();
        let tx = spend(1, 2, 10, &mut utxos);
        let coins = Coins::from([(outpoint(1), Coin::new(created, false))]);
        let r = check(TESTNET, H, vec![tx], &utxos, &coins);
        if ok {
            r.unwrap_or_else(|e| panic!("created at {created}: {e}"));
        } else {
            assert_err(r, "bad-txns-nonfinal");
        }
    }
}

#[test]
fn the_lock_is_the_greatest_over_the_inputs() {
    // The unmet lock is first, so a check of only the last input misses it
    let mut utxos = Utxos::new();
    let mut tx = spend(1, 2, 10, &mut utxos);
    let second = spend(2, 2, 1, &mut utxos);
    tx.inputs.extend(second.inputs);
    let coins = Coins::from([
        (outpoint(1), Coin::new(H - 9, false)),
        (outpoint(2), Coin::new(H - 100, false)),
    ]);
    assert_err(
        check(TESTNET, H, vec![tx], &utxos, &coins),
        "bad-txns-nonfinal",
    );
}

#[test]
fn bip68_is_not_enforced_where_the_node_does_not_enforce_it() {
    let coins = Coins::from([(outpoint(1), Coin::new(H - 1, false))]);
    // Version 1
    let mut utxos = Utxos::new();
    let tx = spend(1, 1, 10, &mut utxos);
    check(TESTNET, H, vec![tx], &utxos, &coins).unwrap();
    // The disable flag
    let mut utxos = Utxos::new();
    let tx = spend(1, 2, DISABLE | 10, &mut utxos);
    check(TESTNET, H, vec![tx], &utxos, &coins).unwrap();
    // Below the CSV height, 770,112 on testnet
    let below = 770_111;
    let mut utxos = Utxos::new();
    let tx = spend(1, 2, 10, &mut utxos);
    let coins_below = Coins::from([(outpoint(1), Coin::new(below - 1, false))]);
    check(TESTNET, below, vec![tx], &utxos, &coins_below).unwrap();
    // At the CSV height it is
    let mut utxos = Utxos::new();
    let tx = spend(1, 2, 10, &mut utxos);
    let coins_at = Coins::from([(outpoint(1), Coin::new(770_111, false))]);
    assert_err(
        check(TESTNET, 770_112, vec![tx], &utxos, &coins_at),
        "bad-txns-nonfinal",
    );
}

#[test]
fn bip68_is_not_enforced_after_genesis() {
    // StandardNonFinalVerifyFlags drops LOCKTIME_VERIFY_SEQUENCE from Genesis
    let mut utxos = Utxos::new();
    let tx = spend(1, 2, 10, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(AFTER_GENESIS - 1, false))]);
    check(MAINNET, AFTER_GENESIS, vec![tx], &utxos, &coins).unwrap();
    // Just before Genesis, 620,538 on mainnet, it is
    let before = 620_537;
    let mut utxos = Utxos::new();
    let tx = spend(1, 2, 10, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(before - 1, false))]);
    assert_err(
        check(MAINNET, before, vec![tx], &utxos, &coins),
        "bad-txns-nonfinal",
    );
}

#[test]
fn an_output_from_the_same_block_has_the_blocks_height() {
    // A lock of 0 blocks is met in the same block, a lock of 1 is not
    for (lock, ok) in [(0, true), (1, false)] {
        let mut utxos = Utxos::new();
        let parent = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
        let child = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: parent.hash(),
                    index: 0,
                },
                unlock_script: Script::new(),
                sequence: lock,
            }],
            outputs: vec![TxOut {
                satoshis: 800,
                lock_script: Script(vec![OP_1]),
            }],
            lock_time: 0,
        };
        utxos.insert(
            child.inputs[0].prev_output.clone(),
            parent.outputs[0].clone(),
        );
        // No coin for the parent's output: the block supplies it
        let coins = Coins::from([(outpoint(1), Coin::new(H - 1, false))]);
        let r = check(TESTNET, H, vec![parent, child], &utxos, &coins);
        if ok {
            r.unwrap_or_else(|e| panic!("lock {lock}: {e}"));
        } else {
            assert_err(r, "bad-txns-nonfinal");
        }
    }
}

// --- BIP68 by time ---

#[test]
fn a_time_lock_counts_from_the_median_time_past_before_the_output() {
    // 1 unit is 512 seconds. The lock is met when the coin's time plus 512
    // is at most the parent's median time past.
    for (coin_time, ok) in [(PARENT_MTP - 512, true), (PARENT_MTP - 511, false)] {
        let mut utxos = Utxos::new();
        let tx = spend(1, 2, TIME | 1, &mut utxos);
        let coins = Coins::from([(
            outpoint(1),
            Coin::new(H - 50, false).with_median_time_past(coin_time),
        )]);
        let r = check(TESTNET, H, vec![tx], &utxos, &coins);
        if ok {
            r.unwrap_or_else(|e| panic!("coin time {coin_time}: {e}"));
        } else {
            assert_err(r, "bad-txns-nonfinal");
        }
    }
}

#[test]
fn a_time_lock_takes_the_coins_time_from_the_headers_where_they_reach() {
    // An output from the parent block: its time is the grandparent's median
    // time past, 3000. 3000 + 512 < 3600, but 3000 + 1024 is not.
    for (units, ok) in [(1, true), (2, false)] {
        let mut utxos = Utxos::new();
        let tx = spend(1, 2, TIME | units, &mut utxos);
        let coins = Coins::from([(outpoint(1), Coin::new(H - 1, false))]);
        let r = check(TESTNET, H, vec![tx], &utxos, &coins);
        if ok {
            r.unwrap_or_else(|e| panic!("{units} units: {e}"));
        } else {
            assert_err(r, "bad-txns-nonfinal");
        }
    }
}

#[test]
fn a_time_lock_beyond_the_headers_needs_the_coins_time() {
    let mut utxos = Utxos::new();
    let tx = spend(1, 2, TIME | 1, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(H - 50, false))]);
    assert_err(
        check(TESTNET, H, vec![tx], &utxos, &coins),
        "median time past",
    );
}

// --- The other arguments ---

#[test]
fn validate_with_coins_checks_the_proof_of_work() {
    // Testnet's limit is too hard for an unmined header
    let mut utxos = Utxos::new();
    let tx = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(H - 1, false))]);
    let b = blk(H, vec![tx]);
    b.validate_unmined_with_coins(
        H,
        TESTNET,
        &history(),
        &utxos,
        &HashSet::new(),
        &coins,
        None,
    )
    .unwrap();
    assert!(b
        .validate_with_coins(
            H,
            TESTNET,
            &history(),
            &utxos,
            &HashSet::new(),
            &coins,
            None
        )
        .is_err());
}

#[test]
fn a_chronicle_context_must_be_for_the_blocks_height() {
    let mut utxos = Utxos::new();
    let tx = spend(1, 1, SEQUENCE_FINAL, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(H - 1, false))]);
    let heights = HashMap::from([(outpoint(1), (H - 1) as u64)]);
    let b = blk(H, vec![tx]);
    let validate = |block_height: u64| {
        let context = ChronicleValidationContext::new(block_height, u64::MAX, &heights, None);
        b.validate_unmined_with_coins(
            H,
            TESTNET,
            &history(),
            &utxos,
            &HashSet::new(),
            &coins,
            Some(&context),
        )
        .map_err(|e| e.to_string())
    };
    validate(H as u64).unwrap();
    assert_err(validate(H as u64 + 1), "differs from Chronicle context");
}

#[test]
fn the_headers_must_reach_back_eleven_blocks_before_the_coin() {
    // An output from 3 blocks back counts from block H - 4, whose median
    // time past needs the 11 headers up to it; the 12 given reach only 9.
    let mut utxos = Utxos::new();
    let tx = spend(1, 2, TIME | 1, &mut utxos);
    let coins = Coins::from([(outpoint(1), Coin::new(H - 3, false))]);
    assert_err(
        check(TESTNET, H, vec![tx.clone()], &utxos, &coins),
        "median time past",
    );
    // Given it, the lock is checked against it
    let coins = Coins::from([(
        outpoint(1),
        Coin::new(H - 3, false).with_median_time_past(PARENT_MTP - 512),
    )]);
    check(TESTNET, H, vec![tx], &utxos, &coins).unwrap();
}
