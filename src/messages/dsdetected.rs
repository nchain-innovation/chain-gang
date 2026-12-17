use std::io::{self, Read, Write};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

use crate::messages::message::Payload;
use crate::messages::{merkle_proof, BlockHeader};
use crate::spv::{TscProof, TscTarget, TxOrId};
use crate::util::{var_int, ChainGangError, Serializable};

/// The only dsdetected message version
pub const DSDETECTED_VERSION: u16 = 1;

fn bad(msg: &str) -> ChainGangError {
    ChainGangError::BadData(msg.to_string())
}

/// One block of a [`Dsdetected`]: the headers from the fork point to the
/// block, and a proof that the block holds a transaction of the double
/// spend
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct DsdetectedBlock {
    /// The block headers, at least one
    pub headers: Vec<BlockHeader>,
    /// The proof of the double-spending transaction: the whole transaction,
    /// against the block's merkle root, at an index above 0
    pub proof: TscProof,
}

/// The dsdetected message: a notice that blocks holding a double spend
/// attempt were seen
///
/// Read as the node's `DSDetected` (bitcoin-sv
/// `src/double_spend/dsdetected_message.h`): version 1, then at least two
/// blocks. Each block has at least one header, and a merkle proof holding
/// the whole transaction, against the block's merkle root, at an index
/// above 0, with only type-0 nodes. These are the checks the node makes when
/// it reads the message. Its later checks, that the blocks fork from a
/// common ancestor and that their transactions spend the same output, are
/// not made here.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Dsdetected {
    /// The message version: [`DSDETECTED_VERSION`]
    pub version: u16,
    /// The blocks, at least two
    pub blocks: Vec<DsdetectedBlock>,
}

impl Dsdetected {
    /// Checks the message as the node does when reading it
    pub fn validate(&self) -> Result<(), ChainGangError> {
        if self.version != DSDETECTED_VERSION {
            return Err(bad("Unsupported dsdetected version"));
        }
        if self.blocks.len() < 2 {
            return Err(bad("A dsdetected needs at least two blocks"));
        }
        for block in self.blocks.iter() {
            if block.headers.is_empty() {
                return Err(bad("A dsdetected block needs at least one header"));
            }
            validate_proof(&block.proof)?;
        }
        Ok(())
    }
}

/// As the node's `DSDetected::BlockDetails::Validate`: flags 5 (the whole
/// transaction, against a merkle root) and an index above 0. That nodes
/// are hashes is checked when the proof is read.
fn validate_proof(proof: &TscProof) -> Result<(), ChainGangError> {
    if !matches!(proof.tx_or_id, TxOrId::Tx(_)) || !matches!(proof.target, TscTarget::MerkleRoot(_))
    {
        return Err(bad("Unsupported dsdetected merkle proof flags"));
    }
    if proof.index == 0 {
        return Err(bad("Unsupported dsdetected merkle proof index"));
    }
    Ok(())
}

impl Serializable<Dsdetected> for Dsdetected {
    fn read(reader: &mut dyn Read) -> Result<Dsdetected, ChainGangError> {
        let version = reader.read_u16::<LittleEndian>()?;
        if version != DSDETECTED_VERSION {
            return Err(bad("Unsupported dsdetected version"));
        }
        // Not preallocated: the counts are the sender's
        let count = merkle_proof::read_size(reader)?;
        let mut blocks = Vec::new();
        for _ in 0..count {
            let header_count = merkle_proof::read_size(reader)?;
            let mut headers = Vec::new();
            for _ in 0..header_count {
                headers.push(BlockHeader::read(reader)?);
            }
            if headers.is_empty() {
                return Err(bad("A dsdetected block needs at least one header"));
            }
            let proof = merkle_proof::read(reader)?;
            validate_proof(&proof)?;
            blocks.push(DsdetectedBlock { headers, proof });
        }
        if blocks.len() < 2 {
            return Err(bad("A dsdetected needs at least two blocks"));
        }
        Ok(Dsdetected { version, blocks })
    }

    /// Writes the message. An `InvalidData` error, with nothing written,
    /// for one that fails [`Dsdetected::validate`], which the node would
    /// refuse and score as misbehaviour.
    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        self.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        self.write_unchecked(writer)
    }
}

impl Dsdetected {
    /// Writes the message as it is, valid or not: for tests of the reader
    pub(crate) fn write_unchecked(&self, writer: &mut dyn Write) -> io::Result<()> {
        writer.write_u16::<LittleEndian>(self.version)?;
        var_int::write(self.blocks.len() as u64, writer)?;
        for block in self.blocks.iter() {
            var_int::write(block.headers.len() as u64, writer)?;
            for header in block.headers.iter() {
                header.write(writer)?;
            }
            merkle_proof::write(&block.proof, writer)?;
        }
        Ok(())
    }
}

impl Payload<Dsdetected> for Dsdetected {
    fn size(&self) -> usize {
        let blocks: usize = self
            .blocks
            .iter()
            .map(|b| {
                var_int::size(b.headers.len() as u64)
                    + BlockHeader::SIZE * b.headers.len()
                    + merkle_proof::size(&b.proof)
            })
            .sum();
        2 + var_int::size(self.blocks.len() as u64) + blocks
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::messages::merkle_proof::tests::{id_proof, tx_proof};
    use crate::util::Hash256;

    fn header(n: u8) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            prev_hash: Hash256([n; 32]),
            merkle_root: Hash256([0xaa; 32]),
            timestamp: 1_700_000_000 + u32::from(n),
            bits: 0x1d00_ffff,
            nonce: u32::from(n),
        }
    }

    pub(crate) fn dsdetected() -> Dsdetected {
        Dsdetected {
            version: DSDETECTED_VERSION,
            blocks: vec![
                DsdetectedBlock {
                    headers: vec![header(1)],
                    proof: tx_proof(1, 1),
                },
                DsdetectedBlock {
                    headers: vec![header(2), header(3)],
                    proof: tx_proof(2, 4),
                },
            ],
        }
    }

    fn bytes(m: &Dsdetected) -> Vec<u8> {
        let mut v = Vec::new();
        m.write_unchecked(&mut v).unwrap();
        v
    }

    fn read(v: &[u8]) -> Result<Dsdetected, ChainGangError> {
        Dsdetected::read(&mut &v[..])
    }

    #[test]
    fn the_layout_is_the_nodes() {
        let m = dsdetected();
        let v = bytes(&m);
        assert_eq!(v.len(), m.size());
        // A u16 version, the block count, then the first block's header
        // count and its 80-byte header
        assert_eq!(&v[..4], &[1, 0, 2, 1]);
        let mut h = Vec::new();
        header(1).write(&mut h).unwrap();
        assert_eq!(&v[4..84], &h[..]);
        // Then its proof, in the node's layout: flags 5
        assert_eq!(v[84], 5);
        assert_eq!(read(&v).unwrap(), m);
        assert!(m.validate().is_ok());
    }

    /// A message the node would refuse, and score, is not written
    #[test]
    fn an_invalid_message_is_not_written() {
        let mut version = dsdetected();
        version.version = 2;
        let mut one_block = dsdetected();
        one_block.blocks.pop();
        let mut no_headers = dsdetected();
        no_headers.blocks[0].headers.clear();
        let mut index_0 = dsdetected();
        index_0.blocks[1].proof.index = 0;
        for m in [version, one_block, no_headers, index_0] {
            let mut v = Vec::new();
            let err = m.write(&mut v).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(v.is_empty());
        }
    }

    #[test]
    fn only_version_one_is_read() {
        let mut v = bytes(&dsdetected());
        v[0] = 2;
        assert!(read(&v).is_err());
        let mut m = dsdetected();
        m.version = 2;
        assert!(m.validate().is_err());
    }

    #[test]
    fn at_least_two_blocks_are_needed() {
        let mut m = dsdetected();
        m.blocks.truncate(1);
        assert!(read(&bytes(&m)).is_err());
        assert!(m.validate().is_err());
        m.blocks.clear();
        assert!(read(&bytes(&m)).is_err());
    }

    #[test]
    fn every_block_needs_a_header() {
        let mut m = dsdetected();
        m.blocks[1].headers.clear();
        assert!(read(&bytes(&m)).is_err());
        assert!(m.validate().is_err());
    }

    #[test]
    fn proofs_hold_the_transaction_against_a_merkle_root() {
        // A txid against a block hash: flags 0, which the node refuses here
        let mut m = dsdetected();
        m.blocks[0].proof = id_proof();
        m.blocks[0].proof.index = 1;
        assert!(read(&bytes(&m)).is_err());
        assert!(m.validate().is_err());
        // The transaction against a block hash: flags 1
        let mut m = dsdetected();
        m.blocks[1].proof.target = TscTarget::BlockHash(Hash256([0xbb; 32]));
        assert!(read(&bytes(&m)).is_err());
        assert!(m.validate().is_err());
        // A txid against a merkle root: flags 4
        let mut m = dsdetected();
        m.blocks[1].proof.tx_or_id = TxOrId::Id(Hash256([7; 32]));
        assert!(read(&bytes(&m)).is_err());
        assert!(m.validate().is_err());
    }

    #[test]
    fn a_proof_of_the_coinbase_is_refused() {
        let mut m = dsdetected();
        m.blocks[1].proof.index = 0;
        assert!(read(&bytes(&m)).is_err());
        assert!(m.validate().is_err());
    }

    // The node's own vectors, from bitcoin-sv v1.2.3
    // src/test/dsdetected_tests.cpp
    const H: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// A block with one header and a proof with these flags, index and
    /// nodes (each a type byte then H)
    fn node_block(flags: &str, index: &str, node_types: &[&str]) -> String {
        let mut b = format!("01 02000000 {H} {H} 00000000 00000000 00000000");
        // The proof: a 10-byte transaction with no inputs or outputs, the
        // merkle root, the nodes
        b += &format!(" {flags} {index} 0a 02000000 00 00 00000000 {H}");
        b += &format!(" {:02x}", node_types.len());
        for t in node_types {
            b += &format!(" {t} {H}");
        }
        b
    }

    fn node_vector(parts: &[&str]) -> Vec<u8> {
        hex::decode(parts.concat().replace(' ', "")).unwrap()
    }

    #[test]
    fn the_nodes_happy_case_is_read() {
        let v = node_vector(&[
            "0100 02 ",
            &node_block("05", "01", &[]),
            " ",
            &node_block("05", "01", &["00"]),
        ]);
        let m = read(&v).unwrap();
        assert_eq!(m.version, 1);
        assert_eq!(m.blocks.len(), 2);
        assert_eq!(m.blocks[0].headers[0].version, 2);
        assert_eq!(m.blocks[1].proof.index, 1);
        assert_eq!(m.blocks[1].proof.nodes.len(), 1);
        assert!(m.validate().is_ok());
        // And written back byte for byte
        assert_eq!(bytes(&m), v);
    }

    #[test]
    fn the_nodes_malformed_cases_are_refused() {
        for (case, parts) in [
            ("version", vec!["0200".to_string()]),
            (
                "block count",
                vec!["0100 01 ".to_string(), node_block("05", "01", &[])],
            ),
            ("no block headers", vec!["0100 02 00".to_string()]),
            (
                "proof flags",
                vec![
                    "0100 02 ".to_string(),
                    node_block("01", "01", &[]),
                    node_block("05", "00", &[]),
                ],
            ),
            (
                "proof index",
                vec![
                    "0100 02 ".to_string(),
                    node_block("05", "00", &[]),
                    node_block("05", "00", &[]),
                ],
            ),
            (
                "node type",
                vec![
                    "0100 02 ".to_string(),
                    node_block("05", "01", &[]),
                    node_block("05", "01", &["01"]),
                ],
            ),
        ] {
            let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
            assert!(read(&node_vector(&parts)).is_err(), "{case}");
        }
    }

    #[test]
    fn a_truncated_message_is_refused() {
        let v = bytes(&dsdetected());
        assert!(read(&v[..v.len() - 1]).is_err());
    }
}
