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
    Getblocktxn::from_indexes(hash, &[u64::from(u32::MAX)]).unwrap();
    // The node refuses, as it reads them, a difference over 32 bits and
    // differences that add up past 32 bits
    for indexes in [
        vec![u64::from(u32::MAX) + 1],
        vec![u64::from(u32::MAX), 0],
        vec![u64::from(u32::MAX) - 1, 1],
    ] {
        let req = Getblocktxn {
            blockhash: hash,
            indexes: indexes.clone(),
        };
        assert!(req.block_indexes().is_err(), "{indexes:?}");
        let err = round_trip(&req).unwrap_err().to_string();
        assert!(err.contains("overflowed 32 bits"), "{indexes:?}: {err}");
    }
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
fn prefilled_indexes_are_checked_as_the_node_checks_them() {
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
    let big = Cmpctblock {
        prefilledtxn: prefilled(&[u64::from(u32::MAX) + 1]),
        ..Default::default()
    };
    let err = round_trip(&big).unwrap_err().to_string();
    assert!(err.contains("overflowed 32 bits"), "{err}");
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
