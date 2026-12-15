//! `Block::validate` rejects the structural block errors the node rejects
//! (#278).
//!
//! Each case was accepted before. Reject reasons in brackets are the node's
//! (bitcoin-sv v1.2.3 `src/validation.cpp`, `src/pow.cpp`).

use std::collections::HashSet;

use chain_gang::messages::{
    Block, BlockHeader, OutPoint, Tx, TxIn, TxOut, COINBASE_OUTPOINT_HASH, COINBASE_OUTPOINT_INDEX,
    MAX_COINBASE_SCRIPTSIG_SIZE, MAX_SATOSHIS, MIN_COINBASE_SCRIPTSIG_SIZE,
};
use chain_gang::network::Network;
use chain_gang::script::op_codes::{OP_1, OP_2, OP_3};
use chain_gang::script::Script;
use chain_gang::util::{ChainGangError, Hash256};
use linked_hash_map::LinkedHashMap;

const NET: Network = Network::BSV_Regtest;
const HEIGHT: i32 = 1000;

type Utxos = LinkedHashMap<OutPoint, TxOut>;

fn coinbase(satoshis: i64) -> Tx {
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: COINBASE_OUTPOINT_HASH,
                index: COINBASE_OUTPOINT_INDEX,
            },
            unlock_script: Script(vec![OP_2, OP_3]),
            sequence: 0xffffffff,
        }],
        outputs: vec![TxOut {
            satoshis,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    }
}

/// Spends a new 1000-satoshi output tagged `tag` to 900, a fee of 100.
fn spend(tag: u8, utxos: &mut Utxos) -> Tx {
    let op = OutPoint {
        hash: Hash256([tag; 32]),
        index: 0,
    };
    utxos.insert(
        op.clone(),
        TxOut {
            satoshis: 1000,
            lock_script: Script(vec![OP_1]),
        },
    );
    spend_outpoint(op, 900)
}

fn spend_outpoint(op: OutPoint, satoshis: i64) -> Tx {
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: op,
            unlock_script: Script::new(),
            sequence: 0xffffffff,
        }],
        outputs: vec![TxOut {
            satoshis,
            lock_script: Script(vec![OP_1]),
        }],
        lock_time: 0,
    }
}

/// Nonces to try before giving up. Regtest's limit is met by about half of
/// all hashes, so a working check succeeds within a few tries; a broken one
/// fails the test here instead of looping for ever.
const MAX_NONCE_TRIES: u32 = 1_000;

fn mine(header: &mut BlockHeader, network: Network) {
    for _ in 0..MAX_NONCE_TRIES {
        if header.check_proof_of_work(network).is_ok() {
            return;
        }
        header.nonce += 1;
    }
    panic!("no nonce in {MAX_NONCE_TRIES} tries meets the target");
}

/// A block of `txns` with its merkle root, mined to regtest's limit
fn blk(txns: Vec<Tx>) -> Block {
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev_hash: Hash256([0; 32]),
            merkle_root: Hash256([0; 32]),
            timestamp: 1,
            bits: 0x207fffff,
            nonce: 0,
        },
        txns,
    };
    b.header.merkle_root = b.merkle_root();
    mine(&mut b.header, NET);
    b
}

/// Eleven headers before [`HEIGHT`], all with timestamp 0, so a block
/// timestamped 1 is after their median time past
fn prev() -> Vec<BlockHeader> {
    vec![BlockHeader::default(); 11]
}

fn check(b: &Block, utxos: &Utxos) -> Result<(), String> {
    b.validate(HEIGHT, NET, &prev(), utxos, &HashSet::new())
        .map_err(|e| e.to_string())
}

fn assert_rejects(b: &Block, utxos: &Utxos, reason: &str) {
    match check(b, utxos) {
        Err(e) if e.contains(reason) => {}
        other => panic!("expected {reason}, got {other:?}"),
    }
}

#[test]
fn every_genesis_block_is_valid() {
    let none = LinkedHashMap::new();
    for net in [
        Network::BSV_Mainnet,
        Network::BSV_Testnet,
        Network::BSV_STN,
        Network::BSV_Regtest,
        Network::BTC_Mainnet,
        Network::BTC_Testnet,
        Network::BCH_Mainnet,
        Network::BCH_Testnet,
    ] {
        let block = net.genesis_block();
        assert_eq!(block.header.hash(), net.genesis_hash(), "{net:?}");
        assert_eq!(block.merkle_root(), block.header.merkle_root, "{net:?}");
        block
            .header
            .validate(net, &[])
            .unwrap_or_else(|e| panic!("{net:?}: {e}"));
        // Block validation follows BSV's rules only, so it refuses BTC and
        // BCH (#318)
        let result = block.validate(0, net, &[], &none, &HashSet::new());
        if net.is_bsv() {
            result.unwrap_or_else(|e| panic!("{net:?}: {e}"));
        } else {
            match result {
                Err(ChainGangError::BadArgument(m)) => {
                    assert!(m.contains("not a BSV network"), "{net:?}: {m}")
                }
                other => panic!("{net:?}: expected a BadArgument, got {other:?}"),
            }
        }
    }
}

#[test]
fn an_honest_block_is_valid() {
    let mut utxos = Utxos::new();
    let a = spend(1, &mut utxos);
    let b = spend(2, &mut utxos);
    check(&blk(vec![coinbase(0), a, b]), &utxos).unwrap();
}

#[test]
fn the_coinbase_must_be_first() {
    let mut utxos = Utxos::new();
    let a = spend(1, &mut utxos);
    assert_rejects(&blk(vec![a, coinbase(0)]), &utxos, "bad-cb-missing");
}

#[test]
fn only_the_first_transaction_may_be_a_coinbase() {
    let mut utxos = Utxos::new();
    let a = spend(1, &mut utxos);
    let mut cb2 = coinbase(0);
    cb2.inputs[0].unlock_script = Script(vec![OP_3, OP_2]);
    assert_rejects(&blk(vec![coinbase(0), a, cb2]), &utxos, "bad-tx-coinbase");
}

#[test]
fn a_repeated_tail_that_keeps_the_merkle_root_is_rejected() {
    // CVE-2012-2459: [cb, a, b] and [cb, a, b, b] share a merkle root.
    let mut utxos = Utxos::new();
    let a = spend(1, &mut utxos);
    let b = spend(2, &mut utxos);
    let honest = blk(vec![coinbase(0), a.clone(), b.clone()]);
    let mutated = blk(vec![coinbase(0), a, b.clone(), b]);
    assert_eq!(honest.header.merkle_root, mutated.header.merkle_root);
    check(&honest, &utxos).unwrap();
    assert_rejects(&mutated, &utxos, "bad-txns-duplicate");
}

#[test]
fn a_repeated_subtree_that_keeps_the_merkle_root_is_rejected() {
    // The node's example: [1..6] and [1..6, 5, 6] share a root, the
    // duplicate pair one level up.
    let mut utxos = Utxos::new();
    let mut txns = vec![coinbase(0)];
    for tag in 1..=5 {
        txns.push(spend(tag, &mut utxos));
    }
    let honest = blk(txns.clone());
    let mut repeated = txns.clone();
    repeated.extend_from_slice(&txns[4..6]);
    let mutated = blk(repeated);
    assert_eq!(honest.header.merkle_root, mutated.header.merkle_root);
    check(&honest, &utxos).unwrap();
    assert_rejects(&mutated, &utxos, "bad-txns-duplicate");
}

#[test]
fn two_transactions_may_not_spend_the_same_outpoint() {
    let mut utxos = Utxos::new();
    let a = spend(1, &mut utxos);
    let mut a2 = a.clone();
    a2.outputs[0].satoshis = 800;
    assert_rejects(
        &blk(vec![coinbase(0), a, a2]),
        &utxos,
        "bad-txns-inputs-missingorspent",
    );
}

#[test]
fn a_transaction_may_spend_an_earlier_one_in_the_block_but_not_a_later_one() {
    let mut utxos = Utxos::new();
    let parent = spend(1, &mut utxos);
    let child_op = OutPoint {
        hash: parent.hash(),
        index: 0,
    };
    utxos.insert(child_op.clone(), parent.outputs[0].clone());
    let child = spend_outpoint(child_op, 800);
    check(
        &blk(vec![coinbase(0), parent.clone(), child.clone()]),
        &utxos,
    )
    .unwrap();
    assert_rejects(
        &blk(vec![coinbase(0), child, parent]),
        &utxos,
        "bad-txns-inputs-missingorspent",
    );
}

#[test]
fn the_blocks_own_coinbase_may_not_be_spent() {
    let cb = coinbase(1000);
    let op = OutPoint {
        hash: cb.hash(),
        index: 0,
    };
    let mut utxos = Utxos::new();
    utxos.insert(op.clone(), cb.outputs[0].clone());
    assert_rejects(
        &blk(vec![cb, spend_outpoint(op, 900)]),
        &utxos,
        "bad-txns-premature-spend-of-coinbase",
    );
}

#[test]
fn the_coinbase_may_claim_the_subsidy_and_fees_and_no_more() {
    let subsidy = NET.block_subsidy(HEIGHT);
    assert_eq!(subsidy, 5_000_000_000 >> (HEIGHT / 150));
    let mut utxos = Utxos::new();
    let a = spend(1, &mut utxos);
    let b = spend(2, &mut utxos);
    let fees = 200;
    check(
        &blk(vec![coinbase(subsidy + fees), a.clone(), b.clone()]),
        &utxos,
    )
    .unwrap();
    assert_rejects(
        &blk(vec![coinbase(subsidy + fees + 1), a, b]),
        &utxos,
        "bad-cb-amount",
    );
    // The issue's case: 21 million coins.
    assert_rejects(
        &blk(vec![coinbase(MAX_SATOSHIS)]),
        &Utxos::new(),
        "bad-cb-amount",
    );
}

#[test]
fn the_subsidy_halves_as_the_node_schedules_it() {
    let main = Network::BSV_Mainnet;
    assert_eq!(main.block_subsidy(0), 5_000_000_000);
    assert_eq!(main.block_subsidy(209_999), 5_000_000_000);
    assert_eq!(main.block_subsidy(210_000), 2_500_000_000);
    assert_eq!(main.block_subsidy(63 * 210_000), 0); // 5e9 >> 63
    assert_eq!(main.block_subsidy(64 * 210_000), 0);
    assert_eq!(main.block_subsidy(i32::MAX), 0);
    assert_eq!(main.block_subsidy(-1), 5_000_000_000);
    assert_eq!(NET.block_subsidy(149), 5_000_000_000);
    assert_eq!(NET.block_subsidy(150), 2_500_000_000);
    assert_eq!(NET.block_subsidy(64 * 150), 0);
}

#[test]
fn the_coinbase_outputs_must_be_in_the_money_range() {
    let mut cb = coinbase(0);
    cb.outputs[0].satoshis = -1;
    assert_rejects(&blk(vec![cb]), &Utxos::new(), "bad-txns-vout-negative");

    let mut cb = coinbase(0);
    cb.outputs[0].satoshis = MAX_SATOSHIS + 1;
    assert_rejects(&blk(vec![cb]), &Utxos::new(), "bad-txns-vout-toolarge");

    let mut cb = coinbase(0);
    cb.outputs[0].satoshis = MAX_SATOSHIS;
    cb.outputs.push(cb.outputs[0].clone());
    assert_rejects(
        &blk(vec![cb]),
        &Utxos::new(),
        "bad-txns-txouttotal-toolarge",
    );

    let mut cb = coinbase(0);
    cb.outputs.clear();
    assert_rejects(&blk(vec![cb]), &Utxos::new(), "bad-txns-vout-empty");
}

#[test]
fn the_coinbase_script_sig_must_be_2_to_100_bytes() {
    // The node's limits are 2 and 100 bytes (consensus.h, CheckCoinbase).
    assert_eq!(MIN_COINBASE_SCRIPTSIG_SIZE, 2);
    assert_eq!(MAX_COINBASE_SCRIPTSIG_SIZE, 100);
    for len in [0, 1, 101] {
        let mut cb = coinbase(0);
        cb.inputs[0].unlock_script = Script(vec![OP_1; len]);
        assert_rejects(&blk(vec![cb]), &Utxos::new(), "bad-cb-length");
    }
    for len in [2, 100] {
        let mut cb = coinbase(0);
        cb.inputs[0].unlock_script = Script(vec![OP_1; len]);
        check(&blk(vec![cb]), &Utxos::new()).unwrap_or_else(|e| panic!("{len}: {e}"));
    }
}

#[test]
fn the_header_must_meet_its_target() {
    let mut b = blk(vec![coinbase(0)]);
    // Target 1: no header hash meets it.
    b.header.bits = 0x03000001;
    assert_rejects(&b, &Utxos::new(), "high-hash");
}

#[test]
fn the_target_may_not_be_easier_than_the_networks_limit() {
    // Mined to regtest's limit, which is easier than testnet's.
    let b = blk(vec![coinbase(0)]);
    assert!(b.header.check_proof_of_work(Network::BSV_Regtest).is_ok());
    let err = b
        .header
        .check_proof_of_work(Network::BSV_Testnet)
        .unwrap_err()
        .to_string();
    assert!(err.contains("easier than the network allows"), "{err}");
}

#[test]
fn the_pow_limits_are_the_nodes() {
    // chainparams.cpp consensus.powLimit
    let main = "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    for net in [Network::BSV_Mainnet, Network::BSV_Testnet, Network::BSV_STN] {
        assert_eq!(net.pow_limit().encode(), main, "{net:?}");
    }
    assert_eq!(
        Network::BSV_Regtest.pow_limit().encode(),
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    );
}

#[test]
fn a_target_just_easier_than_the_limit_is_rejected() {
    // Each is the smallest compact target above its network's limit: 2^224
    // for mainnet, testnet and STN; 0xffff << 240 for regtest.
    for (net, easier, limit) in [
        (Network::BSV_Mainnet, 0x1d010000, 0x1d00ffff),
        (Network::BSV_Testnet, 0x1d010000, 0x1d00ffff),
        (Network::BSV_STN, 0x1d010000, 0x1d00ffff),
        (Network::BSV_Regtest, 0x2100ffff, 0x207fffff),
    ] {
        let mut h = blk(vec![coinbase(0)]).header;
        h.bits = easier;
        let err = h.check_proof_of_work(net).unwrap_err().to_string();
        assert!(
            err.contains("easier than the network allows"),
            "{net:?}: {err}"
        );
        // At the limit the target is allowed; only the hash can fail.
        h.bits = limit;
        if let Err(e) = h.check_proof_of_work(net) {
            assert!(
                e.to_string().contains("Proof of work failed"),
                "{net:?}: {e}"
            );
        }
    }
}

#[test]
fn a_negative_zero_or_overflowing_target_is_rejected() {
    // 0x1d80ffff has the sign bit set. Before, the sign bit was copied into
    // the target as a mantissa bit, making it 129 times easier.
    // 0x22000101 overflows only through its second mantissa byte: its low
    // byte is not zero, so it is not caught as a zero target.
    for bits in [
        0x1d80ffff, 0x00000000, 0x1d000000, 0x02000080, 0x23000100, 0x22000101,
    ] {
        let mut b = blk(vec![coinbase(0)]);
        b.header.bits = bits;
        // Any nonce: the target is refused before the hash is compared.
        assert!(
            b.header
                .check_proof_of_work(Network::BSV_Regtest)
                .unwrap_err()
                .to_string()
                .contains("Bad compact target"),
            "{bits:#010x}"
        );
    }
}

#[test]
fn a_large_transaction_is_allowed_after_genesis() {
    // Regtest runs Genesis rules from its default Genesis height, 10,000: from
    // there the 1 MB pre-Genesis limit does not apply (#308).
    let mut utxos = Utxos::new();
    let mut big = spend(1, &mut utxos);
    big.outputs[0].lock_script = Script(vec![OP_1; 2_000_000]);
    let mut b = blk(vec![coinbase(0), big]);
    // Version 4 for the BIP65 height, which regtest has passed by then
    b.header.version = 4;
    mine(&mut b.header, NET);
    let at = |height| {
        b.validate(height, NET, &prev(), &utxos, &HashSet::new())
            .map_err(|e| e.to_string())
    };
    at(10_000).unwrap();
    assert!(at(9_999).unwrap_err().contains("bad-txns-oversize"));
}

#[test]
fn an_unmined_block_passes_validate_unmined_but_not_validate() {
    let mut utxos = Utxos::new();
    let a = spend(1, &mut utxos);
    let mut template = blk(vec![coinbase(0), a.clone()]);
    for _ in 0..MAX_NONCE_TRIES {
        if template.header.check_proof_of_work(NET).is_err() {
            break;
        }
        template.header.nonce += 1;
    }
    assert_rejects(&template, &utxos, "high-hash");
    template
        .validate_unmined(HEIGHT, NET, &prev(), &utxos, &HashSet::new())
        .unwrap();
    // Everything else is still checked.
    let mut greedy = blk(vec![coinbase(1_000_000_000_000), a]);
    greedy.header.nonce = template.header.nonce;
    let err = greedy
        .validate_unmined(HEIGHT, NET, &prev(), &utxos, &HashSet::new())
        .unwrap_err()
        .to_string();
    assert!(err.contains("bad-cb-amount"), "{err}");
}

#[test]
fn an_input_twice_in_one_transaction_is_a_duplicate_not_a_double_spend() {
    let mut utxos = Utxos::new();
    let mut a = spend(1, &mut utxos);
    a.inputs.push(a.inputs[0].clone());
    assert_rejects(
        &blk(vec![coinbase(0), a.clone()]),
        &utxos,
        "bad-txns-inputs-duplicate",
    );
    // The node checks each transaction on its own (CheckBlock) before the
    // spends between them (ConnectBlock), so the duplicate is reported even
    // when an earlier transaction spends a later one.
    let parent = spend(2, &mut utxos);
    let child = spend_outpoint(
        OutPoint {
            hash: parent.hash(),
            index: 0,
        },
        800,
    );
    assert_rejects(
        &blk(vec![coinbase(0), child, parent, a]),
        &utxos,
        "bad-txns-inputs-duplicate",
    );
}

#[test]
fn a_wrong_merkle_root_is_rejected() {
    let mut b = blk(vec![coinbase(0)]);
    b.header.merkle_root = Hash256([1; 32]);
    mine(&mut b.header, NET);
    assert_rejects(&b, &Utxos::new(), "bad-txnmrklroot");
}

#[test]
fn a_block_with_no_transactions_is_rejected() {
    // With the zero merkle root an empty block gets past the merkle check,
    // as in the node, and is rejected for the missing coinbase.
    let b = blk(vec![]);
    assert_eq!(b.header.merkle_root, Hash256([0; 32]));
    assert_rejects(&b, &Utxos::new(), "bad-cb-missing");
    // With any other root the merkle check comes first.
    let mut b = blk(vec![]);
    b.header.merkle_root = Hash256([1; 32]);
    mine(&mut b.header, NET);
    assert_rejects(&b, &Utxos::new(), "bad-txnmrklroot");
}

#[test]
fn an_empty_block_has_the_zero_merkle_root() {
    let b = Block {
        header: BlockHeader::default(),
        txns: vec![],
    };
    assert_eq!(b.merkle_root(), Hash256([0; 32]));
}
