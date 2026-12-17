//! BIP152 compact blocks as the node encodes them (#315): differential
//! indexes in getblocktxn and prefilled transactions, and SipHash short IDs

use chain_gang::messages::{
    Block, BlockHeader, Cmpctblock, Getblocktxn, OutPoint, PrefilledTransaction, SendCmpct, Tx,
    TxIn, TxOut,
};
use chain_gang::script::Script;
use chain_gang::util::sha256::sha256;
use chain_gang::util::{siphash_hash256, Hash256, Serializable};
use std::io::Cursor;

fn tx(tag: u8) -> Tx {
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([tag; 32]),
                index: 0,
            },
            unlock_script: Script(vec![]),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            satoshis: i64::from(tag),
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    }
}

fn round_trip<T: Serializable<T>>(value: &T) -> Result<T, chain_gang::util::ChainGangError> {
    let mut v = Vec::new();
    value.write(&mut v).unwrap();
    T::read(&mut Cursor::new(&v))
}

// --- getblocktxn ---

#[test]
fn getblocktxn_indexes_are_differential() {
    let hash = Hash256([1; 32]);
    // BIP152: each index is the difference from the previous one, less one
    let req = Getblocktxn::from_indexes(hash, &[1, 2, 7]).unwrap();
    assert_eq!(req.indexes, vec![1, 0, 4]);
    assert_eq!(req.block_indexes().unwrap(), vec![1, 2, 7]);
    // The node's TransactionsRequestSerializationTest indexes
    let req = Getblocktxn::from_indexes(hash, &[0, 1, 3, 4]).unwrap();
    assert_eq!(req.indexes, vec![0, 0, 1, 0]);
    let read = round_trip(&req).unwrap();
    assert_eq!(read.block_indexes().unwrap(), vec![0, 1, 3, 4]);
    // As written on the wire: the hash, the count, then the differences
    let mut v = Vec::new();
    req.write(&mut v).unwrap();
    assert_eq!(&v[32..], &[4, 0, 0, 1, 0]);
}

#[test]
fn getblocktxn_indexes_must_increase_and_fit_32_bits() {
    let hash = Hash256([1; 32]);
    for indexes in [&[2, 2][..], &[3, 1][..]] {
        assert!(
            Getblocktxn::from_indexes(hash, indexes).is_err(),
            "{indexes:?}"
        );
    }
    assert!(Getblocktxn::from_indexes(hash, &[u64::from(u32::MAX) + 1]).is_err());
    let top = Getblocktxn::from_indexes(hash, &[u64::from(u32::MAX)]).unwrap();
    assert_eq!(
        round_trip(&top).unwrap().block_indexes().unwrap(),
        vec![u64::from(u32::MAX)]
    );
    // A difference over 32 bits and differences that add up past 32 bits are
    // refused. The node refuses the first as it reads it (`ReadCompactSize`,
    // whose limit is 2^32 - 1, so var_int::read refuses it here too) and the
    // second as it converts. Index 0xffffffff followed by another index is
    // refused here, which is stricter than the node: it computes the next
    // offset in 32 bits, which wraps to 0, so it accepts the list as it reads
    // it and refuses the request later as out of range.
    for indexes in [
        vec![u64::from(u32::MAX) + 1],
        vec![u64::from(u32::MAX), 0],
        vec![u64::from(u32::MAX) - 1, 1],
        vec![5, u64::MAX],
    ] {
        let req = Getblocktxn {
            blockhash: hash,
            indexes: indexes.clone(),
        };
        assert!(req.block_indexes().is_err(), "{indexes:?}");
        assert!(round_trip(&req).is_err(), "{indexes:?}");
    }
    // Differences that add up past 32 bits are refused by read itself, as
    // soon as they are read: the rest of the request is not needed
    let sum = Getblocktxn {
        blockhash: hash,
        indexes: vec![u64::from(u32::MAX) - 1, 1, 7],
    };
    let mut v = Vec::new();
    sum.write(&mut v).unwrap();
    v.pop();
    let err = Getblocktxn::read(&mut Cursor::new(&v))
        .unwrap_err()
        .to_string();
    assert!(err.contains("overflowed 32 bits"), "{err}");
    let edge = Getblocktxn {
        blockhash: hash,
        indexes: vec![u64::from(u32::MAX) - 1, 0],
    };
    assert_eq!(
        round_trip(&edge).unwrap().block_indexes().unwrap(),
        vec![u64::from(u32::MAX) - 1, u64::from(u32::MAX)]
    );
}

// --- prefilled transactions ---

#[test]
fn prefilled_from_indexes_checks_its_arithmetic() {
    // Indexes past 32 bits, which the node and read refuse, are refused, and
    // u64::MAX neither panics nor wraps round
    for indexes in [
        vec![u64::from(u32::MAX) + 1],
        vec![u64::MAX],
        vec![u64::MAX, 0],
    ] {
        let txs = indexes.iter().map(|&i| (i, tx(1))).collect();
        assert!(
            PrefilledTransaction::from_indexes(txs).is_err(),
            "{indexes:?}"
        );
    }
    let top = PrefilledTransaction::from_indexes(vec![(u64::from(u32::MAX), tx(1))]).unwrap();
    assert_eq!(top[0].index, u64::from(u32::MAX));
}

#[test]
fn prefilled_indexes_are_differential() {
    let prefilled =
        PrefilledTransaction::from_indexes(vec![(0, tx(1)), (1, tx(2)), (5, tx(3))]).unwrap();
    assert_eq!(
        prefilled.iter().map(|p| p.index).collect::<Vec<_>>(),
        vec![0, 0, 3]
    );
    let cmpct = Cmpctblock {
        shortids: vec![vec![0; 6]; 3],
        prefilledtxn: prefilled,
        ..Default::default()
    };
    assert_eq!(cmpct.prefilled_indexes().unwrap(), vec![0, 1, 5]);
    let read = round_trip(&cmpct).unwrap();
    assert_eq!(read, cmpct);
    assert!(PrefilledTransaction::from_indexes(vec![(3, tx(1)), (3, tx(2))]).is_err());
}

#[test]
fn prefilled_indexes_are_checked() {
    let prefilled = |indexes: &[u64]| {
        indexes
            .iter()
            .map(|&index| PrefilledTransaction { index, tx: tx(1) })
            .collect::<Vec<_>>()
    };
    // Index 5 needs at least 4 short IDs before it with two prefilled
    let cmpct = |shortids: usize, indexes: &[u64]| Cmpctblock {
        shortids: vec![vec![0; 6]; shortids],
        prefilledtxn: prefilled(indexes),
        ..Default::default()
    };
    cmpct(4, &[0, 4]).prefilled_indexes().unwrap();
    let err = cmpct(3, &[0, 4])
        .prefilled_indexes()
        .unwrap_err()
        .to_string();
    assert!(err.contains("beyond"), "{err}");
    // An index past the block, however large, never wraps round
    let err = cmpct(4, &[u64::from(u32::MAX), u64::from(u32::MAX)])
        .prefilled_indexes()
        .unwrap_err()
        .to_string();
    assert!(err.contains("beyond"), "{err}");
    // A single index over 32 bits is refused as it is read, as in the node
    // (var_int::read refuses it, as the node's ReadCompactSize does); one of
    // exactly 2^32 - 1 is read
    let big = Cmpctblock {
        prefilledtxn: prefilled(&[u64::from(u32::MAX) + 1]),
        ..Default::default()
    };
    assert!(round_trip(&big).is_err());
    let top = Cmpctblock {
        prefilledtxn: prefilled(&[u64::from(u32::MAX)]),
        ..Default::default()
    };
    assert_eq!(round_trip(&top).unwrap(), top);
}

// --- short IDs ---

#[test]
fn short_ids_are_the_nodes() {
    let mut block = Block {
        header: BlockHeader::default(),
        txns: (1..=5).map(tx).collect(),
    };
    block.header.merkle_root = block.merkle_root();
    let nonce = 0x0123_4567_89ab_cdef;
    let cmpct = Cmpctblock::from_block(&block, nonce);
    // The key: the single SHA-256 of the header and nonce
    let mut data = Vec::new();
    block.header.write(&mut data).unwrap();
    data.extend(nonce.to_le_bytes());
    let hash = sha256(&data);
    let k0 = u64::from_le_bytes(hash[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(hash[8..16].try_into().unwrap());
    assert_eq!(cmpct.short_id_keys(), (k0, k1));
    // The coinbase is prefilled, and every other transaction has the low
    // 6 bytes of its SipHash as its short ID
    assert_eq!(cmpct.prefilledtxn.len(), 1);
    assert_eq!(cmpct.prefilledtxn[0].index, 0);
    assert_eq!(cmpct.prefilledtxn[0].tx, block.txns[0]);
    assert_eq!(cmpct.shortids.len(), 4);
    for (id, tx) in cmpct.shortids.iter().zip(&block.txns[1..]) {
        let full = siphash_hash256(k0, k1, &tx.hash());
        assert_eq!(id.as_slice(), &full.to_le_bytes()[..6]);
        assert_eq!(*id, cmpct.short_id(&tx.hash()));
    }
    // The read message gives the same short IDs and indexes
    let read = round_trip(&cmpct).unwrap();
    assert_eq!(read, cmpct);
    assert_eq!(read.short_id_keys(), (k0, k1));
    assert_eq!(read.prefilled_indexes().unwrap(), vec![0]);
    // Another nonce gives other short IDs
    let other = Cmpctblock::from_block(&block, nonce + 1);
    assert_ne!(other.shortids, cmpct.shortids);
    // Keys computed once give the same short IDs
    let keys = cmpct.short_id_keys();
    for tx in &block.txns {
        assert_eq!(
            Cmpctblock::short_id_with_keys(keys, &tx.hash()),
            cmpct.short_id(&tx.hash())
        );
    }
}

/// Fixed vectors, not computed with the implementation's recipe: the reviewer
/// of #331 ran the node's own `FillShortTxIDSelector` and `GetShortID`
/// (bitcoin-sv v1.2.3) on these, and a pure-Python SipHash-2-4 with Python's
/// SHA-256, following BIP152, gives the same
#[test]
fn short_ids_match_fixed_vectors() {
    let counting = Hash256(core::array::from_fn(|i| i as u8));
    let zero = Cmpctblock {
        header: BlockHeader {
            version: 1,
            ..Default::default()
        },
        nonce: 0,
        ..Default::default()
    };
    assert_eq!(
        zero.short_id_keys(),
        (0x7bcb_f519_4ff6_a955, 0x3b7b_5aed_7316_efc3)
    );
    assert_eq!(
        zero.short_id(&Hash256([0; 32])),
        [0x5c, 0x64, 0x3c, 0x37, 0x47, 0x55]
    );
    assert_eq!(
        zero.short_id(&counting),
        [0x57, 0xcd, 0xc0, 0xff, 0x31, 0xc3]
    );
    let genesis_like = Cmpctblock {
        header: BlockHeader {
            version: 1,
            prev_hash: counting,
            merkle_root: counting,
            timestamp: 1_231_006_505,
            bits: 486_604_799,
            nonce: 2_083_236_893,
        },
        nonce: 305_419_896,
        ..Default::default()
    };
    assert_eq!(
        genesis_like.short_id_keys(),
        (0x5d85_03c2_484f_2c09, 0xd165_92aa_a556_df44)
    );
    assert_eq!(
        genesis_like.short_id(&counting),
        [0x22, 0xc3, 0x8b, 0xcd, 0xaf, 0xab]
    );
}

// --- sendcmpct ---

#[test]
fn sendcmpct_separates_support_from_announcement() {
    // What a BSV node sends after the handshake
    let node = SendCmpct {
        enable: 0,
        version: 1,
    };
    assert!(node.supports_version_1());
    assert!(!node.announce());
    assert!(!node.use_cmpctblock());
    let announce = SendCmpct {
        enable: 1,
        version: 1,
    };
    assert!(announce.supports_version_1() && announce.announce() && announce.use_cmpctblock());
    let v2 = SendCmpct {
        enable: 1,
        version: 2,
    };
    assert!(!v2.supports_version_1() && !v2.use_cmpctblock());
}
