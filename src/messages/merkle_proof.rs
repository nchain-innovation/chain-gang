//! Merkle proofs in P2P messages, as the node's `MerkleProof` (bitcoin-sv
//! `src/merkleproof.h`) reads and writes them
//!
//! The node's layout is the TSC binary format that [`TscProof`] reads,
//! except that:
//! - the node always reads a 32-byte target, whatever the flags say, so only
//!   a block hash or merkle root target is read or written here;
//! - every node is type 0 with a 32-byte value, and an all-zero value marks
//!   a duplicated node, the TSC format's `*`, as the node's
//!   `ComputeMerkleRootFromBranch` reads it. The node writes these zeros in
//!   the proofs of its dataref index (`GetMerkleProof(txid, true)`), which
//!   `datareftx` and `hdrsen`'s miner-info transaction carry.

use std::io::{self, Read, Write};

use byteorder::ReadBytesExt;

use crate::messages::message::Payload;
use crate::messages::Tx;
use crate::spv::{TscNode, TscProof, TscTarget, TxOrId};
use crate::util::{var_int, ChainGangError, Hash256, Serializable};

/// The proof holds the whole transaction, not its id
const FLAG_TX: u8 = 0x01;
/// The target is the block's merkle root, not its hash
const FLAG_MERKLE_ROOT: u8 = 0x04;
/// The only node type the node writes: a hash, or zero for a duplicate
const NODE_HASH: u8 = 0;
/// The value that marks a duplicated node
const DUPLICATE: Hash256 = Hash256([0; 32]);
/// The most nodes a proof can have, as [`TscProof`]
const MAX_NODES: u64 = 64;

fn bad(msg: impl Into<String>) -> ChainGangError {
    ChainGangError::BadData(msg.into())
}

/// Reads a compact size as the node's `ReadCompactSize`, which refuses
/// values over `u32::MAX`
pub(crate) fn read_size(reader: &mut dyn Read) -> Result<u64, ChainGangError> {
    let n = var_int::read(reader)?;
    if n > u64::from(u32::MAX) {
        return Err(bad(format!("Compact size {n} is over u32::MAX")));
    }
    Ok(n)
}

/// Reads a merkle proof in the node's layout
pub(crate) fn read(reader: &mut dyn Read) -> Result<TscProof, ChainGangError> {
    let flags = reader.read_u8()?;
    if flags & !(FLAG_TX | FLAG_MERKLE_ROOT) != 0 {
        // The node would read a 32-byte target for a header or height
        // target, where the TSC format has 80 bytes or a varint
        return Err(bad(format!("Unsupported merkle proof flags {flags:#04x}")));
    }
    let index = read_size(reader)?;
    let tx_or_id = if flags & FLAG_TX != 0 {
        // The node reads the length, then the transaction, without
        // comparing them, and relays a proof whose length is wrong. So a
        // wrong length is accepted here too, as refusing it would let anyone
        // make chain-gang drop the nodes that relay such a message. The
        // length is not kept: a proof is written with its transaction's true
        // length.
        let _len = read_size(reader)?;
        TxOrId::Tx(Tx::read(reader)?)
    } else {
        TxOrId::Id(Hash256::read(reader)?)
    };
    let target = Hash256::read(reader)?;
    let target = if flags & FLAG_MERKLE_ROOT != 0 {
        TscTarget::MerkleRoot(target)
    } else {
        TscTarget::BlockHash(target)
    };
    let count = read_size(reader)?;
    if count > MAX_NODES {
        return Err(bad(format!("Merkle proof with {count} nodes")));
    }
    let mut nodes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let node_type = reader.read_u8()?;
        if node_type != NODE_HASH {
            return Err(bad(format!(
                "Unsupported merkle proof node type {node_type}"
            )));
        }
        let value = Hash256::read(reader)?;
        nodes.push(if value == DUPLICATE {
            TscNode::Duplicate
        } else {
            TscNode::Hash(value)
        });
    }
    Ok(TscProof {
        index,
        tx_or_id,
        target,
        nodes,
    })
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

/// The proof's flags in the node's layout, or an error if the node would
/// read it as something else
fn flags(proof: &TscProof) -> io::Result<u8> {
    let target = match proof.target {
        TscTarget::BlockHash(_) => 0,
        TscTarget::MerkleRoot(_) => FLAG_MERKLE_ROOT,
        TscTarget::Header(_) | TscTarget::Height(_) => {
            return Err(invalid(
                "A P2P merkle proof's target must be a block hash or merkle root",
            ))
        }
    };
    if proof.nodes.contains(&TscNode::Hash(DUPLICATE)) {
        // The node would read it as a duplicate
        return Err(invalid(
            "A P2P merkle proof's node hash cannot be all zeros",
        ));
    }
    if proof.nodes.len() as u64 > MAX_NODES {
        return Err(invalid("A P2P merkle proof has at most 64 nodes"));
    }
    if proof.index > u64::from(u32::MAX) {
        return Err(invalid("A P2P merkle proof's index is at most u32::MAX"));
    }
    let tx = match proof.tx_or_id {
        TxOrId::Tx(_) => FLAG_TX,
        TxOrId::Id(_) => 0,
    };
    Ok(tx | target)
}

/// Writes a merkle proof in the node's layout. Fails, writing nothing, for
/// a proof the node would read differently.
pub(crate) fn write(proof: &TscProof, writer: &mut dyn Write) -> io::Result<()> {
    let flags = flags(proof)?;
    writer.write_all(&[flags])?;
    var_int::write(proof.index, writer)?;
    match &proof.tx_or_id {
        TxOrId::Tx(tx) => {
            var_int::write(tx.size() as u64, writer)?;
            tx.write(writer)?;
        }
        TxOrId::Id(id) => id.write(writer)?,
    }
    match &proof.target {
        TscTarget::BlockHash(h) | TscTarget::MerkleRoot(h) => h.write(writer)?,
        // flags() refused these
        TscTarget::Header(_) | TscTarget::Height(_) => unreachable!(),
    }
    var_int::write(proof.nodes.len() as u64, writer)?;
    for node in proof.nodes.iter() {
        writer.write_all(&[NODE_HASH])?;
        match node {
            TscNode::Hash(h) => h.write(writer)?,
            TscNode::Duplicate => DUPLICATE.write(writer)?,
        }
    }
    Ok(())
}

/// The size of a merkle proof in the node's layout
pub(crate) fn size(proof: &TscProof) -> usize {
    let tx_or_id = match &proof.tx_or_id {
        TxOrId::Tx(tx) => var_int::size(tx.size() as u64) + tx.size(),
        TxOrId::Id(_) => 32,
    };
    1 + var_int::size(proof.index)
        + tx_or_id
        + 32
        + var_int::size(proof.nodes.len() as u64)
        + 33 * proof.nodes.len()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::messages::{OutPoint, TxIn, TxOut};
    use crate::script::Script;

    /// A small transaction
    pub(crate) fn tx(n: u8) -> Tx {
        Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([n; 32]),
                    index: 0,
                },
                unlock_script: Script(vec![0x51]),
                sequence: 0xffff_ffff,
            }],
            outputs: vec![TxOut {
                satoshis: 5,
                lock_script: Script(vec![0x51]),
            }],
            lock_time: 0,
        }
    }

    /// A proof of `tx` against a merkle root, as `dsdetected` carries
    pub(crate) fn tx_proof(n: u8, index: u64) -> TscProof {
        TscProof {
            index,
            tx_or_id: TxOrId::Tx(tx(n)),
            target: TscTarget::MerkleRoot(Hash256([0xaa; 32])),
            nodes: vec![
                TscNode::Hash(Hash256([1; 32])),
                TscNode::Hash(Hash256([2; 32])),
            ],
        }
    }

    /// A proof of a txid against a block hash, as `hdrsen` carries
    pub(crate) fn id_proof() -> TscProof {
        TscProof {
            index: 0,
            tx_or_id: TxOrId::Id(Hash256([7; 32])),
            target: TscTarget::BlockHash(Hash256([0xbb; 32])),
            nodes: vec![TscNode::Hash(Hash256([3; 32]))],
        }
    }

    fn bytes(proof: &TscProof) -> Vec<u8> {
        let mut v = Vec::new();
        write(proof, &mut v).unwrap();
        v
    }

    #[test]
    fn the_layout_is_the_nodes() {
        // Flags 0, index 0, txid, block hash, one node: type 0 then its hash
        let mut expected = vec![0x00, 0x00];
        expected.extend([7; 32]);
        expected.extend([0xbb; 32]);
        expected.push(1);
        expected.push(0);
        expected.extend([3; 32]);
        assert_eq!(bytes(&id_proof()), expected);
        assert_eq!(size(&id_proof()), expected.len());

        // Flags 5: the transaction, with its length, and a merkle root
        let proof = tx_proof(1, 3);
        let v = bytes(&proof);
        let tx_bytes = {
            let mut t = Vec::new();
            tx(1).write(&mut t).unwrap();
            t
        };
        assert_eq!(v[0], 0x05);
        assert_eq!(v[1], 3);
        assert_eq!(v[2] as usize, tx_bytes.len());
        assert_eq!(&v[3..3 + tx_bytes.len()], &tx_bytes[..]);
        assert_eq!(size(&proof), v.len());
    }

    #[test]
    fn proofs_round_trip() {
        for proof in [id_proof(), tx_proof(2, 9)] {
            let v = bytes(&proof);
            let mut r = &v[..];
            assert_eq!(read(&mut r).unwrap(), proof);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn a_zero_node_is_a_duplicate_as_the_node_reads_it() {
        use crate::util::sha256d;
        let parent = |l: &Hash256, r: &Hash256| {
            let mut d = l.0.to_vec();
            d.extend(r.0);
            sha256d(&d)
        };
        // Three transactions: the last is paired with itself
        let t = [Hash256([1; 32]), Hash256([2; 32]), Hash256([3; 32])];
        let root = parent(&parent(&t[0], &t[1]), &parent(&t[2], &t[2]));
        // The proof of the third, as the node's dataref index writes it:
        // a zero for the duplicate, then the left subtree
        let mut v = vec![0x00, 0x02];
        v.extend(t[2].0);
        v.extend([0xbb; 32]);
        v.push(2);
        v.push(0);
        v.extend([0; 32]);
        v.push(0);
        v.extend(parent(&t[0], &t[1]).0);
        let proof = read(&mut &v[..]).unwrap();
        assert_eq!(proof.nodes[0], TscNode::Duplicate);
        assert_eq!(proof.compute_root().unwrap(), root);
        // And it is written back the same
        assert_eq!(bytes(&proof), v);
        assert_eq!(size(&proof), v.len());
    }

    #[test]
    fn flags_the_node_would_read_differently_are_refused() {
        // Header (0x02) and height (0x06) targets, and tree and composite
        for flags in [0x02, 0x06, 0x08, 0x10, 0x07, 0x80] {
            let mut v = bytes(&id_proof());
            v[0] = flags;
            assert!(read(&mut &v[..]).is_err(), "{flags:#04x}");
        }
    }

    #[test]
    fn only_type_0_nodes_are_read() {
        let mut v = bytes(&id_proof());
        let at = v.len() - 33;
        v[at] = 1;
        assert!(read(&mut &v[..]).is_err());
    }

    /// The node reads a wrong transaction length without complaint and
    /// relays it, so it is read here too, and written back correct (#339
    /// review)
    #[test]
    fn a_wrong_transaction_length_is_read_as_the_node_reads_it() {
        let proof = tx_proof(1, 3);
        let good = bytes(&proof);
        for wrong in [0u8, good[2] - 1, good[2] + 1, 0xfc] {
            let mut v = good.clone();
            v[2] = wrong;
            let mut r = &v[..];
            assert_eq!(read(&mut r).unwrap(), proof, "length {wrong}");
            assert!(r.is_empty(), "length {wrong}");
        }
        // Over u32::MAX is still refused, as the node's ReadCompactSize
        let mut v = good[..2].to_vec();
        v.push(0xff);
        v.extend((1u64 << 32).to_le_bytes());
        v.extend(&good[3..]);
        assert!(read(&mut &v[..]).is_err());
    }

    #[test]
    fn sizes_over_u32_max_are_refused() {
        // An index of 2^32, as the node's ReadCompactSize refuses
        let mut v = vec![0x00, 0xff];
        v.extend((1u64 << 32).to_le_bytes());
        v.extend([7; 32]);
        v.extend([0xbb; 32]);
        v.push(0);
        assert!(read(&mut &v[..]).is_err());
        // u32::MAX itself is read, in its canonical 5-byte form
        let mut v = vec![0x00, 0xfe];
        v.extend(u32::MAX.to_le_bytes());
        v.extend([7; 32]);
        v.extend([0xbb; 32]);
        v.push(0);
        assert_eq!(read(&mut &v[..]).unwrap().index, u64::from(u32::MAX));
    }

    #[test]
    fn too_many_nodes_are_refused() {
        let mut proof = id_proof();
        proof.nodes = vec![TscNode::Hash(Hash256([3; 32])); 65];
        assert!(write(&proof, &mut Vec::new()).is_err());
        proof.nodes.pop();
        let v = bytes(&proof);
        assert_eq!(read(&mut &v[..]).unwrap(), proof);
        // 65 whole nodes, so that only the count can make the read fail
        let mut v = v;
        v[66] = 65;
        v.push(NODE_HASH);
        v.extend([3; 32]);
        assert!(read(&mut &v[..]).is_err());
    }

    #[test]
    fn proofs_the_node_would_read_differently_are_not_written() {
        let mut v = Vec::new();
        // A zero hash would be read as a duplicate
        let mut proof = id_proof();
        proof.nodes.push(TscNode::Hash(DUPLICATE));
        assert!(write(&proof, &mut v).is_err());
        let mut proof = id_proof();
        proof.target = TscTarget::Height(5);
        assert!(write(&proof, &mut v).is_err());
        let mut proof = id_proof();
        proof.target = TscTarget::Header(Default::default());
        assert!(write(&proof, &mut v).is_err());
        let mut proof = id_proof();
        proof.index = 1 << 32;
        assert!(write(&proof, &mut v).is_err());
        assert!(v.is_empty());
    }
}
