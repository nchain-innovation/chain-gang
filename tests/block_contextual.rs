//! `Block::validate` makes the node's contextual block checks (#305):
//! the version by height, the timestamp against the median time past,
//! transaction finality, the BIP34 height in the coinbase, and the
//! pre-Genesis sigop limits. Also the fork and Genesis heights (#308).
//!
//! Each case was accepted before. Reject reasons in brackets are the node's
//! (bitcoin-sv v1.2.3 `src/validation.cpp`).

use std::collections::{HashMap, HashSet};

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{
    Block, BlockHeader, OutPoint, Tx, TxIn, TxOut, COINBASE_OUTPOINT_HASH, COINBASE_OUTPOINT_INDEX,
};
use chain_gang::network::Network;
use chain_gang::script::op_codes::{
    OP_0, OP_1, OP_2, OP_3, OP_CHECKMULTISIG, OP_CHECKSIG, OP_ENDIF, OP_EQUAL, OP_HASH160,
    OP_PUSHDATA2,
};
use chain_gang::script::Script;
use chain_gang::transaction::generate_signature;
use chain_gang::transaction::sighash::{sighash, SigHashCache, SIGHASH_ALL};
use chain_gang::util::{hash160, Hash256};
use linked_hash_map::LinkedHashMap;

type Utxos = LinkedHashMap<OutPoint, TxOut>;

const SEQUENCE_FINAL: u32 = 0xffff_ffff;

fn coinbase_with(script_sig: Vec<u8>) -> Tx {
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: COINBASE_OUTPOINT_HASH,
                index: COINBASE_OUTPOINT_INDEX,
            },
            unlock_script: Script(script_sig),
            sequence: SEQUENCE_FINAL,
        }],
        outputs: vec![TxOut {
            satoshis: 0,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    }
}

/// A coinbase whose scriptSig starts with `height`, as BIP34 requires
fn coinbase_at(height: i32) -> Tx {
    let mut script = Script::new();
    script.append_num(height).unwrap();
    // Pad to the 2-byte minimum scriptSig.
    script.append(OP_1);
    coinbase_with(script.0)
}

/// Spends a new 1000-satoshi output tagged `tag`, locked by `lock`, with
/// `unlock`, to an output locked by `out_lock`.
fn spend_with(tag: u8, utxos: &mut Utxos, lock: Script, unlock: Script, out_lock: Script) -> Tx {
    let op = OutPoint {
        hash: Hash256([tag; 32]),
        index: 0,
    };
    utxos.insert(
        op.clone(),
        TxOut {
            satoshis: 1000,
            lock_script: lock,
        },
    );
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: op,
            unlock_script: unlock,
            sequence: SEQUENCE_FINAL,
        }],
        outputs: vec![TxOut {
            satoshis: 900,
            lock_script: out_lock,
        }],
        lock_time: 0,
    }
}

/// Spends an `OP_1` output tagged `tag` to an `OP_1` output
fn spend(tag: u8, utxos: &mut Utxos) -> Tx {
    spend_with(
        tag,
        utxos,
        Script(vec![OP_1]),
        Script::new(),
        Script(vec![OP_1]),
    )
}

/// 11 headers with timestamps 1000, 1010, ..., 1100: median time past 1050
fn history() -> Vec<BlockHeader> {
    (0..11)
        .map(|i| BlockHeader {
            timestamp: 1000 + 10 * i,
            ..Default::default()
        })
        .collect()
}
const MTP: u32 = 1050;

const MAX_NONCE_TRIES: u32 = 1_000;

fn blk(version: u32, timestamp: u32, txns: Vec<Tx>, net: Network) -> Block {
    let mut b = Block {
        header: BlockHeader {
            version,
            prev_hash: Hash256([0; 32]),
            merkle_root: Hash256([0; 32]),
            timestamp,
            bits: 0x207fffff,
            nonce: 0,
        },
        txns,
    };
    b.header.merkle_root = b.merkle_root();
    if net == Network::BSV_Regtest {
        for _ in 0..MAX_NONCE_TRIES {
            if b.header.check_proof_of_work(net).is_ok() {
                return b;
            }
            b.header.nonce += 1;
        }
        panic!("no nonce in {MAX_NONCE_TRIES} tries meets the target");
    }
    b
}

/// Regtest's default Genesis height is 10,000, and its BIP66, BIP65 and CSV
/// heights are 1251, 1351 and 576.
const REGTEST: Network = Network::BSV_Regtest;

fn check_regtest(b: &Block, height: i32, utxos: &Utxos) -> Result<(), String> {
    b.validate(height, REGTEST, &history(), utxos, &HashSet::new())
        .map_err(|e| e.to_string())
}

/// Testnet's proof-of-work limit is too hard to mine in a test, so testnet
/// blocks go through `validate_unmined`, which checks everything else.
const TESTNET: Network = Network::BSV_Testnet;

fn check_testnet(b: &Block, height: i32, utxos: &Utxos) -> Result<(), String> {
    b.validate_unmined(height, TESTNET, &history(), utxos, &HashSet::new())
        .map_err(|e| e.to_string())
}

fn assert_err(result: Result<(), String>, reason: &str) {
    match result {
        Err(e) if e.contains(reason) => {}
        other => panic!("expected {reason}, got {other:?}"),
    }
}

// --- Block version by height (ContextualCheckBlockHeader, bad-version) ---

#[test]
fn the_version_must_rise_at_the_bip66_and_bip65_heights() {
    let utxos = Utxos::new();
    let cb = || vec![coinbase_with(vec![OP_2, OP_3])];
    for (height, version, ok) in [
        (1250, 1, true),
        (1251, 1, false),
        (1251, 2, false),
        (1251, 3, true),
        (1350, 3, true),
        (1351, 3, false),
        (1351, 4, true),
        // BIP9 versions, with the top bits set, are above 4
        (1351, 0x2000_0000, true),
        // The node reads the version as signed, so this is negative
        (1351, 0x8000_0004, false),
    ] {
        let b = blk(version, MTP + 1, cb(), REGTEST);
        let r = check_regtest(&b, height, &utxos);
        if ok {
            r.unwrap_or_else(|e| panic!("height {height} version {version:#x}: {e}"));
        } else {
            assert_err(r, &format!("bad-version({version:#010x})"));
        }
    }
}

#[test]
fn the_version_must_be_2_from_the_bip34_height() {
    // Testnet's BIP34 height is 21111.
    let utxos = Utxos::new();
    let b = blk(1, MTP + 1, vec![coinbase_at(21111)], TESTNET);
    assert_err(check_testnet(&b, 21111, &utxos), "bad-version");
    let b = blk(2, MTP + 1, vec![coinbase_at(21111)], TESTNET);
    check_testnet(&b, 21111, &utxos).unwrap();
}

// --- Timestamp (ContextualCheckBlockHeader, time-too-old) ---

#[test]
fn the_timestamp_must_be_after_the_median_time_past() {
    let utxos = Utxos::new();
    for ts in [MTP - 1, MTP] {
        let b = blk(1, ts, vec![coinbase_with(vec![OP_2, OP_3])], REGTEST);
        assert_err(check_regtest(&b, 1000, &utxos), "time-too-old");
    }
    let b = blk(1, MTP + 1, vec![coinbase_with(vec![OP_2, OP_3])], REGTEST);
    check_regtest(&b, 1000, &utxos).unwrap();
}

#[test]
fn a_block_needs_the_headers_before_it() {
    // Above height 0, at least min(height, 11) headers: with fewer the
    // median time past, and so the timestamp and finality checks, would be
    // wrong.
    // Timestamped after every header in history(), whichever are given
    let b = blk(1, 2000, vec![coinbase_with(vec![OP_2, OP_3])], REGTEST);
    let none = HashSet::new();
    let utxos = Utxos::new();
    let headers = history();
    for (height, given, ok) in [
        (1000, 0, false),
        (1000, 10, false),
        (1000, 11, true),
        (5, 4, false),
        (5, 5, true),
        (1, 0, false),
        (1, 1, true),
    ] {
        let prev = &headers[11 - given..];
        let r = b.validate(height, REGTEST, prev, &utxos, &none);
        assert_eq!(r.is_ok(), ok, "height {height}, {given} headers: {r:?}");
        if !ok {
            let e = r.unwrap_err().to_string();
            assert!(e.contains("headers before it"), "{e}");
        }
        let r = b.validate_unmined(height, REGTEST, prev, &utxos, &none);
        assert_eq!(r.is_ok(), ok, "unmined at height {height}, {given} headers");
    }
    // At height 0 there is no previous block, and so no timestamp check.
    let genesis = blk(1, 0, vec![coinbase_with(vec![OP_2, OP_3])], REGTEST);
    genesis.validate(0, REGTEST, &[], &utxos, &none).unwrap();
}

// --- Finality (ContextualCheckBlock, bad-txns-nonfinal) ---

fn with_lock_time(mut tx: Tx, lock_time: u32, sequence: u32) -> Tx {
    tx.lock_time = lock_time;
    tx.inputs[0].sequence = sequence;
    tx
}

#[test]
fn a_height_lock_must_be_below_the_block_height() {
    let mut utxos = Utxos::new();
    let tx = spend(1, &mut utxos);
    for (lock_time, sequence, ok) in [
        (999, 0, true),
        (1000, 0, false),
        (1001, 0, false),
        // Final sequence numbers make the lock time irrelevant
        (1001, SEQUENCE_FINAL, true),
    ] {
        let txns = vec![
            coinbase_with(vec![OP_2, OP_3]),
            with_lock_time(tx.clone(), lock_time, sequence),
        ];
        let b = blk(1, MTP + 1, txns, REGTEST);
        let r = check_regtest(&b, 1000, &utxos);
        if ok {
            r.unwrap_or_else(|e| panic!("lock time {lock_time}: {e}"));
        } else {
            assert_err(r, "bad-txns-nonfinal");
        }
    }
}

#[test]
fn a_time_lock_is_against_the_median_time_past_from_the_csv_height() {
    // From regtest's CSV height (576) a time lock must be below the median
    // time past, not the block's own timestamp (BIP113).
    const T: u32 = 500_000_000;
    let mut utxos = Utxos::new();
    let tx = spend(1, &mut utxos);
    let block_time = T + 2000;
    let prev: Vec<BlockHeader> = (0..11)
        .map(|i| BlockHeader {
            timestamp: T + 1000 + i,
            ..Default::default()
        })
        .collect();
    let mtp = T + 1005;
    for (height, lock_time, ok) in [
        (1000, mtp - 1, true),
        (1000, mtp, false),
        // Below the block time but not below the median: non-final
        (1000, mtp + 500, false),
        // The median applies from the CSV height itself
        (576, mtp + 500, false),
        // Before the CSV height the block time is the cutoff
        (575, mtp + 500, true),
        (575, block_time, false),
    ] {
        let txns = vec![
            coinbase_with(vec![OP_2, OP_3]),
            with_lock_time(tx.clone(), lock_time, 0),
        ];
        let b = blk(1, block_time, txns, REGTEST);
        let r = b
            .validate(height, REGTEST, &prev, &utxos, &HashSet::new())
            .map_err(|e| e.to_string());
        if ok {
            r.unwrap_or_else(|e| panic!("height {height} lock time {lock_time}: {e}"));
        } else {
            assert_err(r, "bad-txns-nonfinal");
        }
    }
}

#[test]
fn a_lock_time_of_500_000_000_is_a_time() {
    // Below LOCKTIME_THRESHOLD (500,000,000) a lock time is a height, from
    // it a time. At height 1000 with a median time past far above both,
    // 499,999,999 is a height not yet reached and 500,000,000 a time passed.
    const T: u32 = 600_000_000;
    let mut utxos = Utxos::new();
    let tx = spend(1, &mut utxos);
    let prev: Vec<BlockHeader> = (0..11)
        .map(|i| BlockHeader {
            timestamp: T + i,
            ..Default::default()
        })
        .collect();
    for (lock_time, ok) in [(499_999_999, false), (500_000_000, true)] {
        let txns = vec![
            coinbase_with(vec![OP_2, OP_3]),
            with_lock_time(tx.clone(), lock_time, 0),
        ];
        let b = blk(1, T + 100, txns, REGTEST);
        let r = b
            .validate(1000, REGTEST, &prev, &utxos, &HashSet::new())
            .map_err(|e| e.to_string());
        if ok {
            r.unwrap_or_else(|e| panic!("lock time {lock_time}: {e}"));
        } else {
            assert_err(r, "bad-txns-nonfinal");
        }
    }
}

#[test]
fn every_input_must_have_a_final_sequence_number() {
    let mut utxos = Utxos::new();
    let mut tx = with_lock_time(spend(1, &mut utxos), 1000, SEQUENCE_FINAL);
    let second = spend(2, &mut utxos).inputs[0].clone();
    tx.inputs.push(TxIn {
        sequence: 0,
        ..second
    });
    let b = blk(
        1,
        MTP + 1,
        vec![coinbase_with(vec![OP_2, OP_3]), tx],
        REGTEST,
    );
    assert_err(check_regtest(&b, 1000, &utxos), "bad-txns-nonfinal");
}

#[test]
fn the_coinbase_must_be_final_too() {
    let cb = with_lock_time(coinbase_with(vec![OP_2, OP_3]), 1000, 0);
    let b = blk(1, MTP + 1, vec![cb], REGTEST);
    assert_err(check_regtest(&b, 1000, &Utxos::new()), "bad-txns-nonfinal");
}

// --- BIP34 height in the coinbase (ContextualCheckBlock, bad-cb-height) ---

#[test]
fn the_coinbase_must_start_with_the_height_from_bip34() {
    let utxos = Utxos::new();
    let at = |h: i32, cb: Tx| check_testnet(&blk(4, MTP + 1, vec![cb], TESTNET), h, &utxos);
    at(21111, coinbase_at(21111)).unwrap();
    at(500_000, coinbase_at(500_000)).unwrap();
    assert_err(at(21111, coinbase_at(21112)), "bad-cb-height");
    assert_err(at(21111, coinbase_at(2111)), "bad-cb-height");
    assert_err(at(21111, coinbase_with(vec![OP_2, OP_3])), "bad-cb-height");
    // The height must be pushed minimally: 21111 as a 3-byte push is not it.
    assert_err(
        at(21111, coinbase_with(vec![3, 0x77, 0x52, 0x00])),
        "bad-cb-height",
    );
    // Before the BIP34 height anything goes.
    at(21110, coinbase_with(vec![OP_2, OP_3])).unwrap();
}

// --- Pre-Genesis sigop limits (bad-txn-sigops, bad-blk-sigops) ---

/// A testnet height past BIP34, BIP66, BIP65, CSV and P2SH but before
/// Genesis (1344302) and the BCH fork (1155875)
const PRE_GENESIS: i32 = 1_000_000;

fn checksigs(n: usize) -> Script {
    Script(vec![OP_CHECKSIG; n])
}

fn pre_genesis_block(txns: Vec<Tx>) -> Block {
    let mut all = vec![coinbase_at(PRE_GENESIS)];
    all.extend(txns);
    blk(4, MTP + 1, all, TESTNET)
}

#[test]
fn a_transaction_may_have_20000_sigops_before_genesis() {
    let mut utxos = Utxos::new();
    let ok = spend_with(
        1,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        checksigs(20_000),
    );
    check_testnet(&pre_genesis_block(vec![ok]), PRE_GENESIS, &utxos).unwrap();
    let over = spend_with(
        2,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        checksigs(20_001),
    );
    assert_err(
        check_testnet(&pre_genesis_block(vec![over]), PRE_GENESIS, &utxos),
        "bad-txn-sigops",
    );
}

#[test]
fn a_bare_checkmultisig_counts_20_sigops() {
    // Outside a P2SH redeem script the node does not read the key count:
    // 1001 CHECKMULTISIG are 20020 sigops, even after OP_1.
    let mut utxos = Utxos::new();
    let lock = Script([OP_1, OP_CHECKMULTISIG].repeat(1001));
    let tx = spend_with(1, &mut utxos, Script(vec![OP_1]), Script::new(), lock);
    assert_err(
        check_testnet(&pre_genesis_block(vec![tx]), PRE_GENESIS, &utxos),
        "bad-txn-sigops",
    );
}

#[test]
fn counting_stops_at_a_truncated_push() {
    // OP_PUSHDATA2 claims 65535 bytes and the script ends first: the node's
    // iterator stops there, so none of the CHECKSIGs after it count.
    let mut utxos = Utxos::new();
    let mut lock = vec![OP_PUSHDATA2, 0xff, 0xff];
    lock.extend(vec![OP_CHECKSIG; 20_001]);
    let tx = spend_with(
        1,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        Script(lock),
    );
    check_testnet(&pre_genesis_block(vec![tx]), PRE_GENESIS, &utxos).unwrap();
}

#[test]
fn a_block_may_have_20000_sigops_per_started_megabyte_before_genesis() {
    let mut utxos = Utxos::new();
    let a = spend_with(
        1,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        checksigs(10_000),
    );
    let b = spend_with(
        2,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        checksigs(10_000),
    );
    check_testnet(
        &pre_genesis_block(vec![a.clone(), b.clone()]),
        PRE_GENESIS,
        &utxos,
    )
    .unwrap();
    let c = spend_with(
        3,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        checksigs(1),
    );
    let block = pre_genesis_block(vec![a.clone(), b.clone(), c.clone()]);
    assert_err(check_testnet(&block, PRE_GENESIS, &utxos), "bad-blk-sigops");

    // Past 1 MB the limit is 40000: pad the block with two large outputs.
    let pad = |tag: u8, utxos: &mut Utxos| {
        let mut lock = Script::new();
        lock.append_data(&vec![0u8; 600_000]);
        spend_with(tag, utxos, Script(vec![OP_1]), Script::new(), lock)
    };
    let p1 = pad(4, &mut utxos);
    let p2 = pad(5, &mut utxos);
    let block = pre_genesis_block(vec![a, b, c, p1, p2]);
    check_testnet(&block, PRE_GENESIS, &utxos).unwrap();
}

/// A P2SH lock script for `redeem`, and an unlock script that pushes it
fn p2sh(redeem: &[u8]) -> (Script, Script) {
    let mut lock = Script(vec![OP_HASH160, 20]);
    lock.append_slice(&hash160(redeem).0);
    lock.append(OP_EQUAL);
    let mut unlock = Script::new();
    unlock.append_data(redeem);
    (lock, unlock)
}

#[test]
fn a_p2sh_redeem_script_counts_from_the_block_after_the_p2sh_height() {
    // 20001 CHECKSIGs in the redeem script: over the limit once P2SH sigops
    // are counted. The node takes its P2SH flag from the previous block's
    // height (`GetBlockScriptFlags(config, pindex->GetPrev())` tests
    // `height >= p2shHeight`), so testnet, with p2shHeight 519, first counts
    // them in the block at height 520.
    let (lock, unlock) = p2sh(&vec![OP_CHECKSIG; 20_001]);
    let mut utxos = Utxos::new();
    let tx = spend_with(1, &mut utxos, lock, unlock, Script(vec![OP_1]));
    let at = |h: i32| {
        let txns = vec![coinbase_with(vec![OP_2, OP_3]), tx.clone()];
        check_testnet(&blk(1, MTP + 1, txns, TESTNET), h, &utxos)
    };
    for h in [518, 519] {
        let r = at(h);
        assert!(
            !r.as_ref().is_err_and(|e| e.contains("sigops")),
            "{h}: {r:?}"
        );
    }
    assert_err(at(520), "bad-txn-sigops");
    assert_err(
        check_testnet(&pre_genesis_block(vec![tx.clone()]), PRE_GENESIS, &utxos),
        "bad-txn-sigops",
    );
}

#[test]
fn a_p2sh_redeem_script_runs_from_the_block_after_the_p2sh_height() {
    // A redeem script that fails when run. The node's P2SH flag is set from
    // the previous block's height, so on testnet (p2shHeight 519) the block
    // at 519 spends the output as an ordinary script, and the block at 520
    // runs the redeem script (#309).
    let (lock, unlock) = p2sh(&[OP_0]);
    let mut utxos = Utxos::new();
    let tx = spend_with(1, &mut utxos, lock, unlock, Script(vec![OP_1]));
    let block = blk(
        1,
        MTP + 1,
        vec![coinbase_with(vec![OP_2, OP_3]), tx],
        TESTNET,
    );
    check_testnet(&block, 519, &utxos).unwrap();
    assert!(check_testnet(&block, 520, &utxos).is_err());

    // The Chronicle context path takes the height from the block, whatever
    // the context says.
    let heights = HashMap::from_iter(utxos.keys().map(|op| (op.clone(), 0)));
    let with_context = |height: i32, p2sh_active: bool| {
        let context = ChronicleValidationContext::new(height as u64, 1_000_000, &heights, None)
            .with_p2sh_active(p2sh_active);
        block
            .validate_unmined_with_chronicle_context(
                height,
                TESTNET,
                &history(),
                &utxos,
                &HashSet::new(),
                &context,
            )
            .map_err(|e| e.to_string())
    };
    with_context(519, true).unwrap();
    assert!(with_context(520, false).is_err());
}

#[test]
fn a_redeem_script_sigop_count_error_rejects_the_block() {
    // An OP_ENDIF with no IF open is an error in the node's sigop count,
    // reported before the script runs.
    let (lock, unlock) = p2sh(&[OP_ENDIF]);
    let mut utxos = Utxos::new();
    let tx = spend_with(1, &mut utxos, lock, unlock, Script(vec![OP_1]));
    assert_err(
        check_testnet(&pre_genesis_block(vec![tx]), PRE_GENESIS, &utxos),
        "bad-txn-sigops",
    );
}

#[test]
fn a_p2sh_redeem_script_reads_the_key_count() {
    // In a redeem script OP_1 CHECKMULTISIG is 1 sigop, not 20: 1001 of
    // them are within the limit.
    let redeem = [OP_1, OP_CHECKMULTISIG].repeat(1001);
    let (lock, unlock) = p2sh(&redeem);
    let mut utxos = Utxos::new();
    let tx = spend_with(1, &mut utxos, lock, unlock, Script(vec![OP_1]));
    let r = check_testnet(&pre_genesis_block(vec![tx]), PRE_GENESIS, &utxos);
    assert!(!r.as_ref().is_err_and(|e| e.contains("sigops")), "{r:?}");
}

#[test]
fn sigops_are_not_counted_after_genesis() {
    let mut utxos = Utxos::new();
    let tx = spend_with(
        1,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        checksigs(20_001),
    );
    let mut cb = coinbase_with(vec![OP_2, OP_3]);
    cb.outputs[0].lock_script = checksigs(20_001);
    let b = blk(4, MTP + 1, vec![cb, tx], REGTEST);
    // Regtest's default Genesis height is 10,000 (#308).
    check_regtest(&b, 10_000, &utxos).unwrap();
    assert_err(check_regtest(&b, 9_999, &utxos), "bad-txn-sigops");
}

#[test]
fn the_block_total_includes_p2sh_and_coinbase_sigops() {
    // Without P2SH the block has 1 + 10000 sigops; the redeem script adds
    // 9999 or 10000 more. The limit is 20000.
    let block_with = |redeem_sigops: usize| {
        let mut utxos = Utxos::new();
        let mut cb = coinbase_at(PRE_GENESIS);
        cb.outputs[0].lock_script = checksigs(1);
        let bare = spend_with(
            1,
            &mut utxos,
            Script(vec![OP_1]),
            Script::new(),
            checksigs(10_000),
        );
        let (lock, unlock) = p2sh(&vec![OP_CHECKSIG; redeem_sigops]);
        let redeem = spend_with(2, &mut utxos, lock, unlock, Script(vec![OP_1]));
        let b = blk(4, MTP + 1, vec![cb, bare, redeem], TESTNET);
        check_testnet(&b, PRE_GENESIS, &utxos)
    };
    // 20000 in all: the redeem script runs and fails, but the sigops pass.
    let r = block_with(9_999);
    assert!(!r.as_ref().is_err_and(|e| e.contains("sigops")), "{r:?}");
    assert_err(block_with(10_000), "bad-blk-sigops");
}

// --- Fork and Genesis heights (#308) ---

fn check_unmined(b: &Block, height: i32, net: Network, utxos: &Utxos) -> Result<(), String> {
    b.validate_unmined(height, net, &history(), utxos, &HashSet::new())
        .map_err(|e| e.to_string())
}

/// A pay-to-public-key spend signed with SIGHASH_ALL and no FORKID, as
/// signatures were before the August 2017 fork
fn pre_fork_spend(utxos: &mut Utxos) -> Tx {
    let key = [5u8; 32];
    let pk = k256::ecdsa::SigningKey::from_slice(&key)
        .unwrap()
        .verifying_key()
        .to_sec1_bytes();
    let mut lock = Script::new();
    lock.append_data(&pk);
    lock.append(OP_CHECKSIG);
    let mut tx = spend_with(9, utxos, lock.clone(), Script::new(), Script(vec![OP_1]));
    let digest = sighash(&tx, 0, &lock.0, 1000, SIGHASH_ALL, &mut SigHashCache::new()).unwrap();
    let sig = generate_signature(&key, &digest, SIGHASH_ALL).unwrap();
    tx.inputs[0].unlock_script.append_data(&sig);
    tx
}

#[test]
fn forkid_is_required_from_the_block_after_the_fork_height() {
    // The node sets SCRIPT_ENABLE_SIGHASH_FORKID from the previous block's
    // height (`height >= uahfHeight`), so the fork height's own block still
    // takes a signature without FORKID, and the next one does not.
    let mut utxos = Utxos::new();
    let spend = pre_fork_spend(&mut utxos);
    for (net, uahf) in [
        (Network::BSV_Mainnet, 478_558),
        (Network::BSV_Testnet, 1_155_875),
        (Network::BSV_STN, 15),
    ] {
        assert_eq!(net.uahf_height(), Some(uahf));
        let at = |height: i32| {
            // BIP34 needs the height in the coinbase on mainnet and testnet;
            // STN never activates it.
            let cb = if net == Network::BSV_STN {
                coinbase_with(vec![OP_2, OP_3])
            } else {
                coinbase_at(height)
            };
            check_unmined(
                &blk(4, MTP + 1, vec![cb, spend.clone()], net),
                height,
                net,
                &utxos,
            )
        };
        at(uahf).unwrap_or_else(|e| panic!("{net} at {uahf}: {e}"));
        assert!(at(uahf + 1).is_err(), "{net} at {}", uahf + 1);
    }
    // Regtest forked at 0, so every block after its genesis block needs it.
    let b = blk(
        1,
        MTP + 1,
        vec![coinbase_with(vec![OP_2, OP_3]), spend.clone()],
        REGTEST,
    );
    assert!(check_unmined(&b, 1, REGTEST, &utxos).is_err());
    // BCH forked at the same height as BSV mainnet, but block validation
    // follows BSV's rules only, so it refuses BCH (#318). BTC never forked.
    assert_eq!(Network::BCH_Mainnet.uahf_height(), Some(478_558));
    let b = blk(
        4,
        MTP + 1,
        vec![coinbase_at(478_558), spend.clone()],
        Network::BCH_Mainnet,
    );
    assert_err(
        check_unmined(&b, 478_558, Network::BCH_Mainnet, &utxos),
        "not a BSV network",
    );
    assert_eq!(Network::BTC_Mainnet.uahf_height(), None);
}

#[test]
fn genesis_follows_the_nodes_default_heights() {
    // 20,001 sigops in one transaction: over the limit before Genesis, not
    // counted after it. STN's default Genesis height is 100 and regtest's
    // 10,000; chain-gang used to run Genesis rules from their first block.
    let mut utxos = Utxos::new();
    let tx = spend_with(
        1,
        &mut utxos,
        Script(vec![OP_1]),
        Script::new(),
        checksigs(20_001),
    );
    for (net, genesis) in [(Network::BSV_STN, 100), (REGTEST, 10_000)] {
        assert_eq!(net.genesis_height(), Some(genesis));
        let b = blk(
            4,
            MTP + 1,
            vec![coinbase_with(vec![OP_2, OP_3]), tx.clone()],
            net,
        );
        check_unmined(&b, genesis, net, &utxos).unwrap_or_else(|e| panic!("{net}: {e}"));
        assert_err(
            check_unmined(&b, genesis - 1, net, &utxos),
            "bad-txn-sigops",
        );
    }
    for net in [
        Network::BTC_Mainnet,
        Network::BTC_Testnet,
        Network::BCH_Mainnet,
        Network::BCH_Testnet,
    ] {
        assert_eq!(net.genesis_height(), None, "{net}");
    }
}
