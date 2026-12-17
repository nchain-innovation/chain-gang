//! TSC proofs, BUMPs and BEEF (#313), checked against merkle roots that
//! `Block::merkle_root` computes as the node does, and against the BRC
//! examples.

use chain_gang::messages::{Block, BlockHeader, OutPoint, Tx, TxIn, TxOut};
use chain_gang::network::Network;
use chain_gang::script::op_codes::{OP_0, OP_EQUAL, OP_HASH160};
use chain_gang::script::Script;
use chain_gang::spv::{
    Beef, BeefTx, MerklePath, MerklePathLeaf, TscNode, TscProof, TscTarget, TxOrId, VerifyOptions,
    BEEF_V2,
};
use chain_gang::util::{sha256d, Hash256};

fn txs(n: usize) -> Vec<Tx> {
    (0..n)
        .map(|i| Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([i as u8 + 1; 32]),
                    index: 0,
                },
                unlock_script: Script(vec![]),
                sequence: 0xffff_ffff,
            }],
            outputs: vec![TxOut {
                satoshis: i as i64,
                lock_script: Script(vec![]),
            }],
            lock_time: 0,
        })
        .collect()
}

fn block_of(n: usize) -> Block {
    let mut b = Block {
        header: BlockHeader::default(),
        txns: txs(n),
    };
    b.header.merkle_root = b.merkle_root();
    b
}

fn parent(l: &Hash256, r: &Hash256) -> Hash256 {
    sha256d(&[l.0, r.0].concat())
}

/// The levels of the block's merkle tree, as the node builds it: an odd
/// last node is paired with itself
fn levels(block: &Block) -> Vec<Vec<Hash256>> {
    let mut levels = vec![block.txns.iter().map(Tx::hash).collect::<Vec<_>>()];
    while levels.last().unwrap().len() > 1 {
        let row = levels.last().unwrap();
        let next = row
            .chunks(2)
            .map(|pair| parent(&pair[0], pair.get(1).unwrap_or(&pair[0])))
            .collect();
        levels.push(next);
    }
    levels
}

/// The TSC branch for transaction `index`
fn tsc_for(block: &Block, index: usize) -> TscProof {
    let levels = levels(block);
    let mut nodes = Vec::new();
    let mut i = index;
    for row in &levels[..levels.len() - 1] {
        let sibling = i ^ 1;
        nodes.push(match row.get(sibling) {
            Some(h) => TscNode::Hash(*h),
            None => TscNode::Duplicate,
        });
        i >>= 1;
    }
    TscProof {
        index: index as u64,
        tx_or_id: TxOrId::Id(block.txns[index].hash()),
        target: TscTarget::BlockHash(block.header.hash()),
        nodes,
    }
}

/// A BUMP proving every transaction of the block, stored in full
fn bump_for(block: &Block, height: u64) -> MerklePath {
    let levels = levels(block);
    let mut path = Vec::new();
    for (h, row) in levels[..levels.len() - 1].iter().enumerate() {
        let mut level: Vec<MerklePathLeaf> = row
            .iter()
            .enumerate()
            .map(|(offset, hash)| MerklePathLeaf {
                offset: offset as u64,
                hash: Some(*hash),
                txid: h == 0,
            })
            .collect();
        if row.len() % 2 == 1 && row.len() > 1 {
            level.push(MerklePathLeaf {
                offset: row.len() as u64,
                hash: None,
                txid: false,
            });
        }
        path.push(level);
    }
    if path.is_empty() {
        path.push(vec![MerklePathLeaf {
            offset: 0,
            hash: Some(levels[0][0]),
            txid: true,
        }]);
    }
    MerklePath {
        block_height: height,
        path,
    }
}

// --- TSC ---

#[test]
fn tsc_proofs_give_the_nodes_merkle_root() {
    for n in 1..=9 {
        let block = block_of(n);
        for index in 0..n {
            let proof = tsc_for(&block, index);
            assert_eq!(
                proof.compute_root().unwrap(),
                block.header.merkle_root,
                "{n} transactions, index {index}"
            );
            proof.verify(&block.header).unwrap();
            // Both encodings round-trip
            assert_eq!(TscProof::from_json(&proof.to_json()).unwrap(), proof);
            assert_eq!(TscProof::from_hex(&proof.to_hex()).unwrap(), proof);
        }
    }
}

#[test]
fn a_tsc_proof_for_another_block_or_index_fails() {
    let block = block_of(6);
    let other = block_of(7);
    let proof = tsc_for(&block, 2);
    assert!(proof.verify(&other.header).is_err());
    let mut moved = proof.clone();
    moved.index = 3;
    assert!(moved.verify(&block.header).is_err());
    // An index beyond the tree the nodes describe
    let mut beyond = proof.clone();
    beyond.index = 2 + (1 << 3);
    assert!(beyond.compute_root().is_err());
    // A target that is not this header, even with the right nodes
    let mut wrong_target = proof.clone();
    wrong_target.target = TscTarget::BlockHash(other.header.hash());
    assert!(wrong_target.verify(&block.header).is_err());
    let mut wrong_root = proof.clone();
    wrong_root.target = TscTarget::MerkleRoot(other.header.merkle_root);
    assert!(wrong_root.verify(&block.header).is_err());
    let mut wrong_header = proof.clone();
    wrong_header.target = TscTarget::Header(other.header.clone());
    assert!(wrong_header.verify(&block.header).is_err());
    let mut header_target = proof.clone();
    header_target.target = TscTarget::Header(block.header.clone());
    header_target.verify(&block.header).unwrap();
    let mut root_target = proof;
    root_target.target = TscTarget::MerkleRoot(block.header.merkle_root);
    root_target.verify(&block.header).unwrap();
}

#[test]
fn a_tsc_duplicate_must_be_a_left_node() {
    // In a block of 3 the last transaction is paired with itself
    let block = block_of(3);
    let proof = tsc_for(&block, 2);
    assert_eq!(proof.nodes[0], TscNode::Duplicate);
    proof.verify(&block.header).unwrap();
    // A right node equal to its sibling cannot happen (CVE-2012-2459)
    let mut right = tsc_for(&block, 1);
    right.nodes[0] = TscNode::Duplicate;
    assert!(right.compute_root().is_err());
    right.nodes[0] = TscNode::Hash(block.txns[1].hash());
    assert!(right.compute_root().is_err());
}

#[test]
fn a_tsc_proof_may_carry_the_whole_transaction() {
    let block = block_of(5);
    let mut proof = tsc_for(&block, 4);
    proof.tx_or_id = TxOrId::Tx(block.txns[4].clone());
    proof.verify(&block.header).unwrap();
    assert_eq!(TscProof::from_json(&proof.to_json()).unwrap(), proof);
    assert_eq!(TscProof::from_hex(&proof.to_hex()).unwrap(), proof);
    proof.tx_or_id = TxOrId::Tx(block.txns[3].clone());
    assert!(proof.verify(&block.header).is_err());
}

#[test]
fn tsc_json_reads_whatsonchains_form() {
    let block = block_of(4);
    let proof = tsc_for(&block, 1);
    let json = format!(
        r#"[{{"index":1,"txOrId":"{}","target":"{}","nodes":["{}","{}"]}}]"#,
        block.txns[1].hash().encode(),
        block.header.hash().encode(),
        block.txns[0].hash().encode(),
        parent(&block.txns[2].hash(), &block.txns[3].hash()).encode(),
    );
    assert_eq!(
        TscProof::from_json_list(&json).unwrap(),
        vec![proof.clone()]
    );
    // A single object too
    assert_eq!(
        TscProof::from_json_list(&json[1..json.len() - 1]).unwrap(),
        vec![proof]
    );
    // Trees and composite proofs are not supported
    for extra in [r#","proofType":"tree""#, r#","composite":true"#] {
        let j = json[1..json.len() - 2].to_string() + extra + "}";
        assert!(TscProof::from_json(&j).is_err(), "{extra}");
    }
    // A height target (BRC-11) needs a number
    let j = json[1..json.len() - 2].replace(
        &format!(r#""target":"{}""#, block.header.hash().encode()),
        r#""target":42,"targetType":"height""#,
    ) + "}";
    assert_eq!(
        TscProof::from_json(&j).unwrap().target,
        TscTarget::Height(42)
    );
}

#[test]
fn the_tsc_binary_form_is_the_standards() {
    // The standard's example, in its JSON form and its binary form built
    // from the layout it gives: flags 00, index 0c, txid, block hash, five
    // hash nodes, each hash byte-reversed from the JSON
    let json = r#"{"index":12,"txOrId":"ffeff11c25cde7c06d407490d81ef4d0db64aad6ab3d14393530701561a465ef","target":"75edb0a69eb195cdd81e310553aa4d25e18450e08f168532a2c2e9cf447bf169","nodes":["b9ef07a62553ef8b0898a79c291b92c60f7932260888bde0dab2dd2610d8668e","0fc1c12fb1b57b38140442927fbadb3d1e5a5039a5d6db355ea25486374f104d","60b0e75dd5b8d48f2d069229f20399e07766dd651ceeed55ee3c040aa2812547","c0d8dbda46366c2050b430a05508a3d96dc0ed55aea685bb3d9a993f8b97cc6f","391e62b3419d8a943f7dbc7bddc90e30ec724c033000dc0c8872253c27b03a42"]}"#;
    let proof = TscProof::from_json(json).unwrap();
    let rev = |h: &str| {
        let mut b = hex::decode(h).unwrap();
        b.reverse();
        hex::encode(b)
    };
    let mut binary = String::from("000c");
    binary += &rev("ffeff11c25cde7c06d407490d81ef4d0db64aad6ab3d14393530701561a465ef");
    binary += &rev("75edb0a69eb195cdd81e310553aa4d25e18450e08f168532a2c2e9cf447bf169");
    binary += "05";
    for node in [
        "b9ef07a62553ef8b0898a79c291b92c60f7932260888bde0dab2dd2610d8668e",
        "0fc1c12fb1b57b38140442927fbadb3d1e5a5039a5d6db355ea25486374f104d",
        "60b0e75dd5b8d48f2d069229f20399e07766dd651ceeed55ee3c040aa2812547",
        "c0d8dbda46366c2050b430a05508a3d96dc0ed55aea685bb3d9a993f8b97cc6f",
        "391e62b3419d8a943f7dbc7bddc90e30ec724c033000dc0c8872253c27b03a42",
    ] {
        binary += "00";
        binary += &rev(node);
    }
    assert!(binary.starts_with("000cef65a461"));
    assert_eq!(proof.to_hex(), binary);
    assert_eq!(TscProof::from_hex(&binary).unwrap(), proof);
    // Tree and composite flags are refused
    assert!(TscProof::from_hex(&format!("08{}", &binary[2..])).is_err());
    assert!(TscProof::from_hex(&format!("10{}", &binary[2..])).is_err());
    assert!(TscProof::from_hex(&format!("{binary}00")).is_err());
}

// --- BUMP ---

#[test]
fn bumps_give_the_nodes_merkle_root() {
    for n in 1..=9 {
        let block = block_of(n);
        let bump = bump_for(&block, 100);
        for tx in block.txns.iter() {
            assert_eq!(
                bump.compute_root(&tx.hash()).unwrap(),
                block.header.merkle_root,
                "{n} transactions"
            );
            bump.verify_header(&tx.hash(), &block.header).unwrap();
        }
        assert_eq!(MerklePath::from_hex(&bump.to_hex().unwrap()).unwrap(), bump);
        assert_eq!(
            MerklePath::from_json(&bump.to_json().unwrap()).unwrap(),
            bump
        );
    }
}

#[test]
fn a_trimmed_bump_computes_the_nodes_it_leaves_out() {
    // Level 0 holds all 4 transactions; level 1 is empty, as @bsv/sdk trims
    // it, and both its nodes are computed from their children
    let block = block_of(4);
    let mut bump = bump_for(&block, 1);
    bump.path[1].clear();
    for tx in block.txns.iter() {
        assert_eq!(
            bump.compute_root(&tx.hash()).unwrap(),
            block.header.merkle_root
        );
    }
}

// --- BEEF ---

const BRC62_EXAMPLE: &str = include_str!("vectors/brc62_beef.hex");

#[test]
fn the_brc_62_example_parses_and_verifies() {
    let beef = Beef::from_hex(BRC62_EXAMPLE.trim()).unwrap();
    assert_eq!(beef.bumps.len(), 1);
    assert_eq!(beef.txs.len(), 2);
    assert_eq!(beef.to_hex().unwrap(), BRC62_EXAMPLE.trim());
    let BeefTx::Raw {
        tx: parent_tx,
        bump_index: Some(0),
    } = &beef.txs[0]
    else {
        panic!("the parent is mined");
    };
    let root = beef.bumps[0].compute_root(&parent_tx.hash()).unwrap();
    let height = beef.bumps[0].block_height;
    let trusted = |r: &Hash256, h: u64| *r == root && h == height;
    // The child's signature is checked against the parent's output
    beef.verify(&trusted, true).unwrap();
    // A chain that does not know the root rejects it
    let unknown = |_: &Hash256, _: u64| false;
    assert!(beef.verify(&unknown, false).is_err());
    // A changed child no longer matches its signature
    let mut changed = beef.clone();
    if let BeefTx::Raw { tx, .. } = &mut changed.txs[1] {
        tx.outputs[0].satoshis -= 1;
    }
    assert!(changed.verify(&trusted, true).is_err());
    changed.verify(&trusted, false).unwrap();
}

#[test]
fn a_child_must_follow_its_parent() {
    let beef = Beef::from_hex(BRC62_EXAMPLE.trim()).unwrap();
    let mut swapped = beef.clone();
    swapped.txs.swap(0, 1);
    let any = |_: &Hash256, _: u64| true;
    assert!(swapped.verify(&any, false).is_err());
    // An unproven transaction with no parent in the BEEF
    let mut orphan = beef;
    orphan.txs.remove(0);
    assert!(orphan.verify(&any, false).is_err());
}

#[test]
fn atomic_beef_is_about_one_transaction() {
    let mut beef = Beef::from_hex(BRC62_EXAMPLE.trim()).unwrap();
    let any = |_: &Hash256, _: u64| true;
    let child = beef.last_txid().unwrap();
    beef.atomic_txid = Some(child);
    let hex = beef.to_hex().unwrap();
    assert!(hex.starts_with("01010101"));
    let parsed = Beef::from_hex(&hex).unwrap();
    assert_eq!(parsed, beef);
    parsed.verify(&any, true).unwrap();
    // The subject must be in it, and everything must be its ancestor
    let mut parent_only = beef.clone();
    parent_only.atomic_txid = Some(beef.txs[0].txid());
    assert!(parent_only.verify(&any, false).is_err());
    let mut missing = beef;
    missing.atomic_txid = Some(Hash256([7; 32]));
    let err = missing.verify(&any, false).unwrap_err().to_string();
    assert!(err.contains("is not in it"), "{err}");
}

#[test]
fn beef_v2_carries_txid_only_entries() {
    let beef = Beef::from_hex(BRC62_EXAMPLE.trim()).unwrap();
    let any = |_: &Hash256, _: u64| true;
    let mut v2 = beef.clone();
    v2.version = BEEF_V2;
    assert_eq!(Beef::from_hex(&v2.to_hex().unwrap()).unwrap(), v2);
    v2.verify(&any, true).unwrap();
    // The parent by its txid alone: the child's spend is taken on trust,
    // so its scripts cannot be checked
    v2.txs[0] = BeefTx::TxidOnly(beef.txs[0].txid());
    v2.bumps.clear();
    let parsed = Beef::from_hex(&v2.to_hex().unwrap()).unwrap();
    assert_eq!(parsed, v2);
    // Nothing in it is proven, so it is rejected unless txid-only entries
    // are allowed, as in `@bsv/sdk`
    let err = parsed.verify(&any, false).unwrap_err().to_string();
    assert!(err.contains("is txid-only"), "{err}");
    let allow = |verify_scripts| {
        VerifyOptions::default()
            .with_verify_scripts(verify_scripts)
            .with_allow_txid_only(true)
    };
    parsed.verify_with(&any, &allow(false)).unwrap();
    let err = parsed
        .verify_with(&any, &allow(true))
        .unwrap_err()
        .to_string();
    assert!(err.contains("spends a txid-only transaction"), "{err}");
    // An Atomic BEEF whose subject is txid-only never asks the chain
    let asked = std::cell::Cell::new(false);
    let watching = |_: &Hash256, _: u64| {
        asked.set(true);
        true
    };
    let subject = Beef {
        version: BEEF_V2,
        bumps: vec![],
        txs: vec![BeefTx::TxidOnly(Hash256([5; 32]))],
        atomic_txid: Some(Hash256([5; 32])),
    };
    assert!(subject.verify(&watching, false).is_err());
    subject.verify_with(&watching, &allow(false)).unwrap();
    assert!(!asked.get());
    // Version 1 has no txid-only entries
    let mut v1 = v2;
    v1.version = chain_gang::spv::BEEF_V1;
    assert!(v1.check().is_err());
}

#[test]
fn a_bump_must_give_one_root_for_all_its_transactions() {
    let block = block_of(4);
    let mut bump = bump_for(&block, 100);
    let entries = |bump: &MerklePath| Beef {
        version: chain_gang::spv::BEEF_V1,
        bumps: vec![bump.clone()],
        txs: vec![
            BeefTx::Raw {
                tx: block.txns[0].clone(),
                bump_index: Some(0),
            },
            BeefTx::Raw {
                tx: block.txns[2].clone(),
                bump_index: Some(0),
            },
        ],
        atomic_txid: None,
    };
    let root = block.header.merkle_root;
    let trusted = |r: &Hash256, h: u64| *r == root && h == 100;
    entries(&bump).verify(&trusted, false).unwrap();
    // A wrong stored node on the first transaction's path only: the chain
    // is asked about the first root alone, so the BUMP itself must agree
    let any = |_: &Hash256, _: u64| true;
    let right = bump.path[1].iter_mut().find(|l| l.offset == 1).unwrap();
    right.hash = Some(Hash256([9; 32]));
    let err = entries(&bump).verify(&any, false).unwrap_err().to_string();
    assert!(err.contains("for others"), "{err}");
    // Nor is such a BEEF written, as it could not be read back
    let err = entries(&bump).to_hex().unwrap_err().to_string();
    assert!(err.contains("BUMP 0 cannot be written"), "{err}");
}

/// An unmined transaction with no inputs rests on nothing, so it cannot be
/// the root of a chain of unmined transactions
#[test]
fn an_unmined_transaction_needs_inputs() {
    let root = Tx {
        version: 1,
        inputs: vec![],
        outputs: vec![TxOut {
            satoshis: 100,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    };
    let child = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: root.hash(),
                index: 0,
            },
            unlock_script: Script(vec![]),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![],
        lock_time: 0,
    };
    let beef = Beef {
        version: chain_gang::spv::BEEF_V1,
        bumps: vec![],
        txs: vec![
            BeefTx::Raw {
                tx: root,
                bump_index: None,
            },
            BeefTx::Raw {
                tx: child,
                bump_index: None,
            },
        ],
        atomic_txid: None,
    };
    let any = |_: &Hash256, _: u64| true;
    let err = beef.verify(&any, false).unwrap_err().to_string();
    assert!(err.contains("has no inputs and no BUMP"), "{err}");
}

/// A parent mined before Genesis is checked as pre-Genesis: its P2SH output
/// runs its redeem script
#[test]
fn a_parent_is_checked_in_the_era_of_its_block() {
    // A P2SH output whose redeem script, OP_0, fails when run
    let redeem = vec![OP_0];
    let mut lock = vec![OP_HASH160, 20];
    lock.extend_from_slice(&chain_gang::util::hash160(&redeem).0);
    lock.push(OP_EQUAL);
    let parent = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([3; 32]),
                index: 0,
            },
            unlock_script: Script(vec![]),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            satoshis: 1_000,
            lock_script: Script(lock),
        }],
        lock_time: 0,
    };
    let child = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: parent.hash(),
                index: 0,
            },
            unlock_script: Script(vec![1, OP_0]),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            satoshis: 900,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    };
    let txid = parent.hash();
    let beef_at = |height: u64| Beef {
        version: chain_gang::spv::BEEF_V1,
        bumps: vec![MerklePath {
            block_height: height,
            path: vec![vec![MerklePathLeaf {
                offset: 0,
                hash: Some(txid),
                txid: true,
            }]],
        }],
        txs: vec![
            BeefTx::Raw {
                tx: parent.clone(),
                bump_index: Some(0),
            },
            BeefTx::Raw {
                tx: child.clone(),
                bump_index: None,
            },
        ],
        atomic_txid: None,
    };
    let any = |_: &Hash256, _: u64| true;
    let genesis = Network::BSV_Mainnet.genesis_height().unwrap() as u64;
    // Mined after Genesis, the output is a plain hash check, which passes
    beef_at(genesis).verify(&any, true).unwrap();
    // Mined before it, BIP16 runs the redeem script, which fails
    assert!(beef_at(genesis - 1).verify(&any, true).is_err());
    beef_at(genesis - 1).verify(&any, false).unwrap();
    // The era follows the network's heights
    let testnet = VerifyOptions::default().with_network(Network::BSV_Testnet);
    assert!(beef_at(genesis).verify_with(&any, &testnet).is_err());
}

#[test]
fn malformed_beef_is_rejected() {
    let hex = BRC62_EXAMPLE.trim();
    // Unknown version, trailing bytes, truncation
    assert!(Beef::from_hex(&format!("0300beef{}", &hex[8..])).is_err());
    assert!(Beef::from_hex(&format!("{hex}00")).is_err());
    assert!(Beef::from_hex(&hex[..hex.len() - 2]).is_err());
    // A BUMP index past the BUMPs, and a transaction not in its BUMP
    let mut beef = Beef::from_hex(hex).unwrap();
    if let BeefTx::Raw { bump_index, .. } = &mut beef.txs[0] {
        *bump_index = Some(1);
    }
    assert!(beef.check().is_err());
    let mut beef = Beef::from_hex(hex).unwrap();
    if let BeefTx::Raw { bump_index, .. } = &mut beef.txs[1] {
        *bump_index = Some(0);
    }
    assert!(beef.check().is_err());
    // The same transaction twice
    let mut beef = Beef::from_hex(hex).unwrap();
    beef.txs.push(beef.txs[1].clone());
    assert!(beef.check().is_err());
}

/// A transaction spending `prevs`, with one output per entry of `outputs`
fn spend(prevs: &[(Hash256, u32)], outputs: usize, lock_time: u32, sequence: u32) -> Tx {
    Tx {
        version: 1,
        inputs: prevs
            .iter()
            .map(|(hash, index)| TxIn {
                prev_output: OutPoint {
                    hash: *hash,
                    index: *index,
                },
                unlock_script: Script(vec![]),
                sequence,
            })
            .collect(),
        outputs: (0..outputs)
            .map(|_| TxOut {
                satoshis: 100,
                lock_script: Script(vec![]),
            })
            .collect(),
        lock_time,
    }
}

/// A BEEF of `mined`, each in a block of its own at its height with a
/// one-transaction BUMP, then `unmined`, in that order
fn beef_of(mined: &[(Tx, u64)], unmined: &[Tx]) -> Beef {
    let bumps = mined
        .iter()
        .map(|(tx, height)| MerklePath {
            block_height: *height,
            path: vec![vec![MerklePathLeaf {
                offset: 0,
                hash: Some(tx.hash()),
                txid: true,
            }]],
        })
        .collect();
    let txs = mined
        .iter()
        .enumerate()
        .map(|(i, (tx, _))| BeefTx::Raw {
            tx: tx.clone(),
            bump_index: Some(i),
        })
        .chain(unmined.iter().map(|tx| BeefTx::Raw {
            tx: tx.clone(),
            bump_index: None,
        }))
        .collect();
    Beef {
        version: chain_gang::spv::BEEF_V1,
        bumps,
        txs,
        atomic_txid: None,
    }
}

const FINAL: u32 = 0xffff_ffff;

fn verify_err(beef: &Beef, options: &VerifyOptions) -> String {
    let any = |_: &Hash256, _: u64| true;
    match beef.verify_with(&any, options) {
        Ok(()) => panic!("should fail"),
        Err(e) => e.to_string(),
    }
}

fn no_scripts() -> VerifyOptions {
    VerifyOptions::default().with_verify_scripts(false)
}

/// At most one of two transactions spending the same output can be mined
#[test]
fn no_two_transactions_spend_one_output() {
    let any = |_: &Hash256, _: u64| true;
    let parent = spend(&[(Hash256([3; 32]), 0)], 2, 0, FINAL);
    let p = parent.hash();
    let x = spend(&[(p, 0)], 1, 0, FINAL);
    let y = spend(&[(p, 1)], 1, 0, FINAL);
    let z = spend(&[(x.hash(), 0), (y.hash(), 0)], 1, 0, FINAL);
    beef_of(&[(parent.clone(), 100)], &[x.clone(), y, z])
        .verify_with(&any, &no_scripts())
        .unwrap();
    // Y spends P:0 as X does
    let y = spend(&[(p, 0)], 1, 1, FINAL);
    let z = spend(&[(x.hash(), 0), (y.hash(), 0)], 1, 0, FINAL);
    let err = verify_err(
        &beef_of(&[(parent.clone(), 100)], &[x, y, z]),
        &no_scripts(),
    );
    assert!(
        err.contains("which another transaction in the BEEF spends"),
        "{err}"
    );
    // An unmined transaction spending what a mined one spends
    let mined = spend(&[(p, 0)], 1, 0, FINAL);
    let unmined = spend(&[(p, 0)], 1, 1, FINAL);
    let err = verify_err(
        &beef_of(&[(parent.clone(), 100), (mined, 101)], &[unmined]),
        &no_scripts(),
    );
    assert!(err.contains("which another transaction"), "{err}");
    // One transaction spending an output twice
    let twice = spend(&[(p, 0), (p, 0)], 1, 0, FINAL);
    let err = verify_err(&beef_of(&[(parent, 100)], &[twice]), &no_scripts());
    assert!(err.contains("which another transaction"), "{err}");
}

/// Coinbases all spend the null outpoint, but none of them spends anything
#[test]
fn coinbases_are_not_double_spends() {
    let any = |_: &Hash256, _: u64| true;
    let coinbase = |n: u8| Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: chain_gang::messages::COINBASE_OUTPOINT_HASH,
                index: chain_gang::messages::COINBASE_OUTPOINT_INDEX,
            },
            unlock_script: Script(vec![3, n, 0, 0]),
            sequence: FINAL,
        }],
        outputs: vec![TxOut {
            satoshis: 100,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    };
    beef_of(&[(coinbase(1), 100), (coinbase(2), 101)], &[])
        .verify_with(&any, &no_scripts())
        .unwrap();
}

/// An unmined transaction must be final in the next block, as the node's
/// mempool requires (`IsFinalTx`)
#[test]
fn an_unmined_transaction_must_be_final() {
    let any = |_: &Hash256, _: u64| true;
    let parent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    let p = parent.hash();
    let check = |lock_time, sequence, options: &VerifyOptions| {
        beef_of(
            &[(parent.clone(), 100)],
            &[spend(&[(p, 0)], 1, lock_time, sequence)],
        )
        .verify_with(&any, options)
    };
    // With no tip given, the next block is the Chronicle height
    let next = chain_gang::chronicle::CHRONICLE_ACTIVATION_MAINNET;
    let lock = u32::try_from(next).unwrap();
    check(lock - 1, 0, &no_scripts()).unwrap();
    let err = check(lock, 0, &no_scripts()).unwrap_err().to_string();
    assert!(err.contains("is not final in block"), "{err}");
    // Final sequence numbers make any lock time final
    check(lock, FINAL, &no_scripts()).unwrap();
    check(2_000_000_000, FINAL, &no_scripts()).unwrap();
    // A tip moves the next block on
    let tip = |tip_height, median_time_past| {
        no_scripts()
            .with_tip_height(tip_height)
            .with_median_time_past(median_time_past)
    };
    check(1_000_000, 0, &tip(Some(1_000_000), None)).unwrap();
    assert!(check(1_000_001, 0, &tip(Some(1_000_000), None)).is_err());
    // A time lock needs the tip's median time past
    let time = 1_700_000_000;
    let err = check(time, 0, &no_scripts()).unwrap_err().to_string();
    assert!(err.contains("give median_time_past"), "{err}");
    check(time, 0, &tip(None, Some(time + 1))).unwrap();
    let err = check(time, 0, &tip(None, Some(time)))
        .unwrap_err()
        .to_string();
    assert!(err.contains("is not final in block"), "{err}");
}

/// A coinbase output can be spent only 100 blocks on
#[test]
fn a_coinbase_must_mature_before_it_is_spent() {
    let any = |_: &Hash256, _: u64| true;
    let coinbase = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: chain_gang::messages::COINBASE_OUTPOINT_HASH,
                index: chain_gang::messages::COINBASE_OUTPOINT_INDEX,
            },
            unlock_script: Script(vec![3, 1, 0, 0]),
            sequence: FINAL,
        }],
        outputs: vec![TxOut {
            satoshis: 100,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    };
    let child = spend(&[(coinbase.hash(), 0)], 1, 0, FINAL);
    let beef = beef_of(&[(coinbase, 1_000_000)], &[child]);
    let at = |tip_height| no_scripts().with_tip_height(Some(tip_height));
    // Spent in block 1,000,001, then 1,000,099: too soon
    let err = verify_err(&beef, &no_scripts());
    assert!(err.contains("before it matures"), "{err}");
    let err = verify_err(&beef, &at(1_000_098));
    assert!(err.contains("before it matures"), "{err}");
    // Block 1,000,100 is 100 blocks on
    beef.verify_with(&any, &at(1_000_099)).unwrap();
    // A mined parent that is not a coinbase can be spent at once
    let parent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    let child = spend(&[(parent.hash(), 0)], 1, 0, FINAL);
    beef_of(&[(parent, 1_000_000)], &[child])
        .verify_with(&any, &no_scripts())
        .unwrap();
}

/// A mined parent's own parents are ancestors of the subject too
#[test]
fn atomic_beef_may_carry_a_mined_parents_ancestors() {
    let any = |_: &Hash256, _: u64| true;
    let grandparent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    let parent = spend(&[(grandparent.hash(), 0)], 1, 0, FINAL);
    let subject = spend(&[(parent.hash(), 0)], 1, 0, FINAL);
    let mined = [(grandparent, 100), (parent, 101)];
    let mut beef = beef_of(&mined, std::slice::from_ref(&subject));
    beef.atomic_txid = Some(subject.hash());
    beef.verify_with(&any, &no_scripts()).unwrap();
    // A mined transaction that is not an ancestor still fails
    let stranger = spend(&[(Hash256([4; 32]), 0)], 1, 0, FINAL);
    let mut beef = beef_of(
        &[mined[0].clone(), mined[1].clone(), (stranger, 102)],
        std::slice::from_ref(&subject),
    );
    beef.atomic_txid = Some(subject.hash());
    let err = verify_err(&beef, &no_scripts());
    assert!(err.contains("is not an ancestor of"), "{err}");
}

fn coinbase_tx(n: u8) -> Tx {
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: chain_gang::messages::COINBASE_OUTPOINT_HASH,
                index: chain_gang::messages::COINBASE_OUTPOINT_INDEX,
            },
            unlock_script: Script(vec![3, n, 0, 0]),
            sequence: FINAL,
        }],
        outputs: vec![TxOut {
            satoshis: 100,
            lock_script: Script(vec![]),
        }],
        lock_time: 0,
    }
}

/// A one-leaf BUMP at `height` that no transaction in the BEEF uses
fn stray_bump(height: u64) -> MerklePath {
    MerklePath {
        block_height: height,
        path: vec![vec![MerklePathLeaf {
            offset: 0,
            hash: Some(Hash256([0x5a; 32])),
            txid: true,
        }]],
    }
}

/// A BUMP no transaction uses is checked with the chain too, so its height
/// cannot make a coinbase look mature or a lock time look final
#[test]
fn a_bump_no_transaction_uses_is_still_checked() {
    let coinbase = coinbase_tx(1);
    let child = spend(&[(coinbase.hash(), 0)], 1, 0, FINAL);
    let mut beef = beef_of(&[(coinbase.clone(), 1_000_000)], &[child]);
    let known_root = coinbase.hash();
    // The chain knows the coinbase's block only
    let chain = |r: &Hash256, h: u64| *r == known_root && h == 1_000_000;
    let err = beef
        .verify_with(&chain, &no_scripts())
        .unwrap_err()
        .to_string();
    assert!(err.contains("before it matures"), "{err}");
    beef.bumps.push(stray_bump(2_000_000));
    let err = beef
        .verify_with(&chain, &no_scripts())
        .unwrap_err()
        .to_string();
    assert!(err.contains("BUMP 1 root"), "{err}");
    // A chain that does know that block lets its height count
    let both = |r: &Hash256, h: u64| {
        (*r == known_root && h == 1_000_000) || (*r == Hash256([0x5a; 32]) && h == 2_000_000)
    };
    beef.verify_with(&both, &no_scripts()).unwrap();

    // The same for a lock time
    let parent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    let locked = spend(&[(parent.hash(), 0)], 1, 3_000_000, 0);
    let parent_root = parent.hash();
    let mut beef = beef_of(&[(parent, 1_000_000)], &[locked]);
    let chain = |r: &Hash256, h: u64| *r == parent_root && h == 1_000_000;
    let err = beef
        .verify_with(&chain, &no_scripts())
        .unwrap_err()
        .to_string();
    assert!(err.contains("is not final in block"), "{err}");
    beef.bumps.push(stray_bump(3_500_000));
    let err = beef
        .verify_with(&chain, &no_scripts())
        .unwrap_err()
        .to_string();
    assert!(err.contains("BUMP 1 root"), "{err}");
}

/// A tip below the Chronicle height is the tip: a chain shorter than it,
/// as regtest's often is, still has its coinbases checked
#[test]
fn a_tip_below_the_chronicle_height_is_used() {
    let any = |_: &Hash256, _: u64| true;
    let coinbase = coinbase_tx(1);
    let child = spend(&[(coinbase.hash(), 0)], 1, 0, FINAL);
    let beef = beef_of(&[(coinbase, 100)], &[child]);
    let regtest = |tip| {
        no_scripts()
            .with_network(Network::BSV_Regtest)
            .with_tip_height(tip)
    };
    let err = verify_err(&beef, &regtest(Some(100)));
    assert!(err.contains("at height 101, before it matures"), "{err}");
    let err = verify_err(&beef, &regtest(Some(198)));
    assert!(err.contains("before it matures"), "{err}");
    beef.verify_with(&any, &regtest(Some(199))).unwrap();
    // With no tip, the next block is at least the Chronicle height
    beef.verify_with(&any, &regtest(None)).unwrap();
    // A height lock against the real tip
    let parent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    let locked = spend(&[(parent.hash(), 0)], 1, 150, 0);
    let beef = beef_of(&[(parent, 100)], &[locked]);
    let err = verify_err(&beef, &regtest(Some(149)));
    assert!(err.contains("is not final in block 150"), "{err}");
    beef.verify_with(&any, &regtest(Some(150))).unwrap();
    // A BUMP above the tip is an error in the caller's tip
    let err = verify_err(&beef, &regtest(Some(99)));
    assert!(err.contains("above the tip height 99"), "{err}");
}

/// Amounts are checked without the scripts too
#[test]
fn amounts_are_checked_without_the_scripts() {
    let any = |_: &Hash256, _: u64| true;
    let parent = spend(&[(Hash256([3; 32]), 0)], 2, 0, FINAL);
    let p = parent.hash();
    let mut child = spend(&[(p, 0), (p, 1)], 1, 0, FINAL);
    // 200 in, 200 out
    child.outputs[0].satoshis = 200;
    beef_of(&[(parent.clone(), 100)], std::slice::from_ref(&child))
        .verify_with(&any, &no_scripts())
        .unwrap();
    child.outputs[0].satoshis = 201;
    let err = verify_err(&beef_of(&[(parent.clone(), 100)], &[child]), &no_scripts());
    assert!(
        err.contains("spends 200 satoshis into outputs of 201"),
        "{err}"
    );
    // An output out of range
    let mut child = spend(&[(p, 0)], 1, 0, FINAL);
    child.outputs[0].satoshis = -1;
    let err = verify_err(&beef_of(&[(parent.clone(), 100)], &[child]), &no_scripts());
    assert!(err.contains("bad-txns-vout-negative"), "{err}");
    // A parent output out of range
    let mut big = parent.clone();
    big.outputs[0].satoshis = chain_gang::messages::MAX_SATOSHIS + 1;
    let child = spend(&[(big.hash(), 0)], 1, 0, FINAL);
    let err = verify_err(&beef_of(&[(big, 100)], &[child]), &no_scripts());
    assert!(
        err.contains("out of range (bad-txns-inputvalues-outofrange)"),
        "{err}"
    );
    // Parents whose outputs sum past the most satoshis there are
    let mut rich = spend(&[(Hash256([3; 32]), 0)], 2, 0, FINAL);
    rich.outputs[0].satoshis = chain_gang::messages::MAX_SATOSHIS;
    rich.outputs[1].satoshis = 1;
    let r = rich.hash();
    let child = spend(&[(r, 0), (r, 1)], 1, 0, FINAL);
    let err = verify_err(&beef_of(&[(rich, 100)], &[child]), &no_scripts());
    assert!(err.contains("more than the most satoshis"), "{err}");
}

/// A BEEF must hold a transaction to be about
#[test]
fn an_empty_beef_does_not_verify() {
    let asked = std::cell::Cell::new(false);
    let chain = |_: &Hash256, _: u64| {
        asked.set(true);
        true
    };
    let beef = Beef {
        version: chain_gang::spv::BEEF_V1,
        bumps: vec![],
        txs: vec![],
        atomic_txid: None,
    };
    let err = beef.verify(&chain, false).unwrap_err().to_string();
    assert!(err.contains("no transactions"), "{err}");
    assert!(!asked.get());
}

// --- Mutation gaps the review found ---

fn tsc_with_nodes(n: usize, index: u64) -> TscProof {
    TscProof {
        index,
        tx_or_id: TxOrId::Id(Hash256([1; 32])),
        target: TscTarget::Height(1),
        nodes: (0..n)
            .map(|i| TscNode::Hash(Hash256([i as u8 + 2; 32])))
            .collect(),
    }
}

/// A proof may have 64 nodes, one per level of the tallest tree, and no more
#[test]
fn a_tsc_proof_may_have_64_nodes_and_no_more() {
    let proof = tsc_with_nodes(64, u64::MAX);
    proof.compute_root().unwrap();
    assert_eq!(TscProof::from_hex(&proof.to_hex()).unwrap(), proof);
    let proof = tsc_with_nodes(65, 0);
    assert!(proof.compute_root().is_err());
    let err = TscProof::from_hex(&proof.to_hex()).unwrap_err().to_string();
    assert!(err.contains("65 nodes"), "{err}");
    // 63 nodes cover indexes below 2^63
    tsc_with_nodes(63, (1 << 63) - 1).compute_root().unwrap();
    let err = tsc_with_nodes(63, 1 << 63)
        .compute_root()
        .unwrap_err()
        .to_string();
    assert!(err.contains("beyond a tree of 63 levels"), "{err}");
}

/// The binary flags for each target, as the standard's table gives them
#[test]
fn the_tsc_binary_flags_are_the_standards() {
    let block = block_of(2);
    let base = tsc_for(&block, 0);
    let targets = [
        (TscTarget::BlockHash(block.header.hash()), "00"),
        (TscTarget::Header(block.header.clone()), "02"),
        (TscTarget::MerkleRoot(block.header.merkle_root), "04"),
        (TscTarget::Height(7), "06"),
        (TscTarget::Height(1 << 40), "06"),
    ];
    for (target, flags) in targets {
        let proof = TscProof {
            target: target.clone(),
            ..base.clone()
        };
        let hex = proof.to_hex();
        assert_eq!(&hex[..2], flags, "{target:?}");
        assert_eq!(TscProof::from_hex(&hex).unwrap(), proof);
        // With the whole transaction, bit 0 is set as well
        let with_tx = TscProof {
            tx_or_id: TxOrId::Tx(block.txns[0].clone()),
            ..proof
        };
        let hex = with_tx.to_hex();
        assert_eq!(
            hex[1..2],
            *format!("{}", flags.as_bytes()[1] - b'0' + 1),
            "{target:?}"
        );
        assert_eq!(TscProof::from_hex(&hex).unwrap(), with_tx);
    }
}

/// verify_tx proves a given transaction; verify alone proves whichever
/// transaction the proof is of
#[test]
fn verify_tx_ties_the_proof_to_a_transaction() {
    let block = block_of(4);
    let proof = tsc_for(&block, 1);
    proof.verify(&block.header).unwrap();
    proof
        .verify_tx(&block.txns[1].hash(), &block.header)
        .unwrap();
    let err = proof
        .verify_tx(&block.txns[2].hash(), &block.header)
        .unwrap_err()
        .to_string();
    assert!(err.contains("The TSC proof is of"), "{err}");
}

/// A transaction declared longer than the input is refused without
/// allocating the length
#[test]
fn a_tsc_transaction_longer_than_the_input_is_refused() {
    // Flags 01 (transaction), index 0, length 2^20, then nothing
    let err = TscProof::from_hex("0100fe00001000")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("TSC transaction declares 1048576 bytes"),
        "{err}"
    );
}

/// A parent mined before Chronicle is checked as pre-Chronicle: an opcode
/// Chronicle restored is disabled in its output
#[test]
fn a_parent_is_checked_before_chronicle_by_its_block() {
    use chain_gang::script::op_codes::{OP_1, OP_2, OP_2MUL};
    let parent = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([3; 32]),
                index: 0,
            },
            unlock_script: Script(vec![]),
            sequence: FINAL,
        }],
        outputs: vec![TxOut {
            satoshis: 1_000,
            lock_script: Script(vec![OP_2MUL, OP_2, OP_EQUAL]),
        }],
        lock_time: 0,
    };
    let mut child = spend(&[(parent.hash(), 0)], 1, 0, FINAL);
    child.inputs[0].unlock_script = Script(vec![OP_1]);
    let chronicle = chain_gang::chronicle::CHRONICLE_ACTIVATION_MAINNET;
    let any = |_: &Hash256, _: u64| true;
    beef_of(&[(parent.clone(), chronicle)], std::slice::from_ref(&child))
        .verify(&any, true)
        .unwrap();
    let err = beef_of(
        &[(parent.clone(), chronicle - 1)],
        std::slice::from_ref(&child),
    )
    .verify(&any, true)
    .unwrap_err()
    .to_string();
    assert!(err.contains("disabled pre-Chronicle opcode"), "{err}");
    // An unmined parent's outputs are current, so Chronicle's
    let mut grandchild = spend(&[(child.hash(), 0)], 1, 0, FINAL);
    let mut middle = child.clone();
    middle.outputs[0].lock_script = Script(vec![OP_2MUL, OP_2, OP_EQUAL]);
    grandchild.inputs[0].prev_output.hash = middle.hash();
    grandchild.inputs[0].unlock_script = Script(vec![OP_1]);
    beef_of(&[(parent, chronicle)], &[middle, grandchild])
        .verify(&any, true)
        .unwrap();
}

/// Scripts run in policy mode, as for a transaction sent to the mempool
#[test]
fn scripts_are_checked_by_policy() {
    let parent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    let any = |_: &Hash256, _: u64| true;
    let mut child = spend(&[(parent.hash(), 0)], 1, 0, FINAL);
    // 5 pushed as one byte, where OP_5 is the minimal push
    child.inputs[0].unlock_script = Script(vec![1, 5]);
    let err = beef_of(&[(parent.clone(), 100)], &[child.clone()])
        .verify(&any, true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("Non-minimal push"), "{err}");
    child.inputs[0].unlock_script = Script(vec![chain_gang::script::op_codes::OP_5]);
    beef_of(&[(parent, 100)], &[child])
        .verify(&any, true)
        .unwrap();
}

/// Signatures must use SIGHASH_FORKID
#[test]
fn signatures_must_use_forkid() {
    use chain_gang::script::op_codes::{OP_CHECKSIG, OP_NOT};
    let mut parent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    parent.outputs[0].lock_script = Script(vec![OP_CHECKSIG, OP_NOT]);
    let mut child = spend(&[(parent.hash(), 0)], 1, 0, FINAL);
    // A strict DER signature (r = s = 1) with SIGHASH_ALL and no FORKID,
    // and the generator as the key
    let mut unlock = vec![9, 0x30, 6, 2, 1, 1, 2, 1, 1, 0x01, 33];
    unlock.extend(
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap(),
    );
    child.inputs[0].unlock_script = Script(unlock);
    let any = |_: &Hash256, _: u64| true;
    let err = beef_of(&[(parent, 100)], &[child])
        .verify(&any, true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("SIGHASH_FORKID not present"), "{err}");
}

/// The output a transaction spends is the one its outpoint names
#[test]
fn the_output_spent_is_the_one_named() {
    let mut parent = spend(&[(Hash256([3; 32]), 0)], 2, 0, FINAL);
    // Output 0 fails, output 1 passes
    parent.outputs[0].lock_script = Script(vec![OP_0]);
    let mut child = spend(&[(parent.hash(), 1)], 1, 0, FINAL);
    child.inputs[0].unlock_script = Script(vec![chain_gang::script::op_codes::OP_1]);
    let any = |_: &Hash256, _: u64| true;
    beef_of(&[(parent.clone(), 100)], std::slice::from_ref(&child))
        .verify(&any, true)
        .unwrap();
    child.inputs[0].prev_output.index = 0;
    assert!(beef_of(&[(parent, 100)], &[child])
        .verify(&any, true)
        .is_err());
}

/// Reading checks the BEEF as Beef::check does
#[test]
fn reading_a_beef_checks_it() {
    let mut beef = Beef::from_hex(BRC62_EXAMPLE.trim()).unwrap();
    beef.txs.push(beef.txs[1].clone());
    let hex = beef.to_hex().unwrap();
    let err = Beef::from_hex(&hex).unwrap_err().to_string();
    assert!(err.contains("in the BEEF twice"), "{err}");
}

/// With no tip given, the next block is the one after the highest BUMP
#[test]
fn the_next_block_is_after_the_highest_bump() {
    let any = |_: &Hash256, _: u64| true;
    let coinbase = coinbase_tx(1);
    let child = spend(&[(coinbase.hash(), 0)], 1, 0, FINAL);
    let other = spend(&[(Hash256([4; 32]), 0)], 1, 0, FINAL);
    let at = |height| {
        beef_of(
            &[(coinbase.clone(), 1_000_000), (other.clone(), height)],
            std::slice::from_ref(&child),
        )
    };
    // Block 1,000,099 is the highest, so the child is in 1,000,100
    at(1_000_099).verify_with(&any, &no_scripts()).unwrap();
    let err = verify_err(&at(1_000_098), &no_scripts());
    assert!(
        err.contains("at height 1000099, before it matures"),
        "{err}"
    );
}

/// Scripts run under Chronicle rules even when the tip is below its height:
/// a version 2 transaction may push 5 in one byte, which Chronicle's
/// relaxed rules allow
#[test]
fn scripts_run_under_chronicle_below_its_height() {
    let any = |_: &Hash256, _: u64| true;
    let parent = spend(&[(Hash256([3; 32]), 0)], 1, 0, FINAL);
    let mut child = spend(&[(parent.hash(), 0)], 1, 0, FINAL);
    child.version = 2;
    child.inputs[0].unlock_script = Script(vec![1, 5]);
    let regtest = VerifyOptions::default()
        .with_network(Network::BSV_Regtest)
        .with_tip_height(Some(20_000));
    let beef = beef_of(&[(parent, 19_000)], &[child]);
    beef.verify_with(&any, &regtest).unwrap();
    beef.verify_with(&any, &regtest.clone().with_tip_height(Some(100_000)))
        .unwrap();
    // The same tip below the Chronicle height
    let low = |beef: &Beef| {
        beef.verify_with(
            &any,
            &VerifyOptions::default()
                .with_network(Network::BSV_Regtest)
                .with_tip_height(Some(14_000)),
        )
    };
    let mut early = beef.clone();
    early.bumps[0].block_height = 13_000;
    low(&early).unwrap();
}
