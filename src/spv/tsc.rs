//! TSC merkle proofs (BRC-10, with BRC-11's height target): the format
//! WhatsOnChain serves at `/tx/{txid}/proof/tsc`

use crate::messages::{BlockHeader, Tx};
use crate::util::{read_exact_vec, sha256d, var_int, ChainGangError, Hash256, Serializable};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

fn bad(msg: impl Into<String>) -> ChainGangError {
    ChainGangError::BadData(msg.into())
}

/// The most nodes a proof can have: one per level of a tree of 2^64
/// transactions
const MAX_NODES: usize = 64;

/// What a TSC proof's `target` identifies its block by
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TscTarget {
    /// The block's hash (`targetType` `hash`, the default)
    BlockHash(Hash256),
    /// The block's header (`header`)
    Header(BlockHeader),
    /// The block's merkle root (`merkleRoot`)
    MerkleRoot(Hash256),
    /// The block's height (`height`, BRC-11)
    Height(u64),
}

/// The proven transaction, or just its id
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TxOrId {
    /// The txid
    Id(Hash256),
    /// The whole transaction
    Tx(Tx),
}

impl TxOrId {
    /// The txid
    pub fn txid(&self) -> Hash256 {
        match self {
            TxOrId::Id(id) => *id,
            TxOrId::Tx(tx) => tx.hash(),
        }
    }
}

/// One node of a TSC proof
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TscNode {
    /// A sibling hash
    Hash(Hash256),
    /// `*`: the sibling is a copy of the computed node, as for the last node
    /// of a level with an odd number of nodes
    Duplicate,
}

/// A TSC merkle proof of one transaction: a branch, not a tree, and not
/// composite, which the standard leaves to extensions
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TscProof {
    /// The transaction's position in its block
    pub index: u64,
    /// The transaction or its id
    pub tx_or_id: TxOrId,
    /// What identifies the block
    pub target: TscTarget,
    /// The sibling at each level, from the transactions up
    pub nodes: Vec<TscNode>,
}

fn parent(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(&left.0);
    data[32..].copy_from_slice(&right.0);
    sha256d(&data)
}

impl TscProof {
    /// The merkle root the proof gives, as the standard computes it: at
    /// each level the computed node is the left child if its index is even,
    /// and a sibling equal to it (or `*`) is allowed only then, since a
    /// merkle tree copies only a last, left, node.
    ///
    /// The index must fit the proof: below 2^(number of nodes).
    pub fn compute_root(&self) -> Result<Hash256, ChainGangError> {
        if self.nodes.len() > MAX_NODES {
            return Err(bad(format!("TSC proof with {} nodes", self.nodes.len())));
        }
        if self.nodes.len() < MAX_NODES && self.index >> self.nodes.len() != 0 {
            return Err(bad(format!(
                "TSC index {} is beyond a tree of {} levels",
                self.index,
                self.nodes.len()
            )));
        }
        let mut working = self.tx_or_id.txid();
        let mut index = self.index;
        for (level, node) in self.nodes.iter().enumerate() {
            let sibling = match node {
                TscNode::Hash(hash) => *hash,
                TscNode::Duplicate => working,
            };
            working = if index.is_multiple_of(2) {
                parent(&working, &sibling)
            } else if sibling == working {
                return Err(bad(format!(
                    "TSC node at level {level} copies a right-hand node"
                )));
            } else {
                parent(&sibling, &working)
            };
            index >>= 1;
        }
        Ok(working)
    }

    /// Verifies the proof against `header`, which the caller must have from
    /// headers it trusts: the target must identify that header (its hash,
    /// the header itself, or its merkle root; a height target the caller
    /// must have used to look it up), and the computed root must be its
    /// merkle root.
    ///
    /// This proves that the proof's own transaction ([`TxOrId::txid`]) is in
    /// the block, whichever transaction that is: a proof of any other
    /// transaction in the same block passes too. To prove a given
    /// transaction, use [`TscProof::verify_tx`].
    pub fn verify(&self, header: &BlockHeader) -> Result<(), ChainGangError> {
        match &self.target {
            TscTarget::BlockHash(hash) if *hash != header.hash() => {
                return Err(bad(format!(
                    "TSC target {} is not the header's hash {}",
                    hash.encode(),
                    header.hash().encode()
                )))
            }
            TscTarget::Header(target) if target != header => {
                return Err(bad("TSC target header is not the given header"))
            }
            TscTarget::MerkleRoot(root) if *root != header.merkle_root => {
                return Err(bad("TSC target merkle root is not the header's"))
            }
            _ => {}
        }
        let root = self.compute_root()?;
        if root != header.merkle_root {
            return Err(bad(format!(
                "TSC proof gives root {}, the header has {}",
                root.encode(),
                header.merkle_root.encode()
            )));
        }
        Ok(())
    }

    /// [`TscProof::verify`], and the proof is of `txid`
    pub fn verify_tx(&self, txid: &Hash256, header: &BlockHeader) -> Result<(), ChainGangError> {
        self.check_txid(txid)?;
        self.verify(header)
    }

    /// An error unless the proof is of `txid`
    pub fn check_txid(&self, txid: &Hash256) -> Result<(), ChainGangError> {
        let proven = self.tx_or_id.txid();
        if proven != *txid {
            return Err(bad(format!(
                "The TSC proof is of {}, not {}",
                proven.encode(),
                txid.encode()
            )));
        }
        Ok(())
    }

    /// Decodes the JSON form, as WhatsOnChain serves it: `index`, `txOrId`,
    /// `target`, `nodes` (hashes, or `*`), and optionally `targetType`
    /// (`hash`, `header`, `merkleRoot` or `height`), `proofType` (`branch`
    /// only) and `composite` (`false` only). Hashes are in the usual
    /// reversed hex.
    pub fn from_json(s: &str) -> Result<TscProof, ChainGangError> {
        let json: JsonProof = serde_json::from_str(s)?;
        TscProof::from_json_proof(json)
    }

    /// Decodes WhatsOnChain's `/proof/tsc` response: a proof, or a list of
    /// them, one per block the transaction is in
    pub fn from_json_list(s: &str) -> Result<Vec<TscProof>, ChainGangError> {
        let value: serde_json::Value = serde_json::from_str(s)?;
        let proofs: Vec<JsonProof> = match value {
            serde_json::Value::Array(_) => serde_json::from_value(value)?,
            _ => vec![serde_json::from_value(value)?],
        };
        proofs.into_iter().map(TscProof::from_json_proof).collect()
    }

    fn from_json_proof(json: JsonProof) -> Result<TscProof, ChainGangError> {
        if json.proof_type.as_deref().is_some_and(|t| t != "branch") {
            return Err(bad("Only branch TSC proofs are supported"));
        }
        if json.composite == Some(true) {
            return Err(bad("Composite TSC proofs are not supported"));
        }
        let tx_or_id = if json.tx_or_id.len() == 64 {
            TxOrId::Id(Hash256::decode(&json.tx_or_id)?)
        } else {
            let bytes = hex::decode(&json.tx_or_id).map_err(|e| bad(e.to_string()))?;
            TxOrId::Tx(read_exactly::<Tx>(&bytes)?)
        };
        let target = match (json.target_type.as_deref(), &json.target) {
            (None | Some("hash"), serde_json::Value::String(t)) => {
                TscTarget::BlockHash(Hash256::decode(t)?)
            }
            (Some("merkleRoot"), serde_json::Value::String(t)) => {
                TscTarget::MerkleRoot(Hash256::decode(t)?)
            }
            (Some("header"), serde_json::Value::String(t)) => {
                let bytes = hex::decode(t).map_err(|e| bad(e.to_string()))?;
                TscTarget::Header(read_exactly::<BlockHeader>(&bytes)?)
            }
            (Some("height"), serde_json::Value::Number(n)) => TscTarget::Height(
                n.as_u64()
                    .ok_or_else(|| bad("TSC height target is not a height"))?,
            ),
            (kind, _) => {
                return Err(bad(format!(
                    "TSC target does not suit targetType {}",
                    kind.unwrap_or("hash")
                )))
            }
        };
        let nodes = json
            .nodes
            .iter()
            .map(|n| match n.as_str() {
                "*" => Ok(TscNode::Duplicate),
                hash => Ok(TscNode::Hash(Hash256::decode(hash)?)),
            })
            .collect::<Result<Vec<_>, ChainGangError>>()?;
        Ok(TscProof {
            index: json.index,
            tx_or_id,
            target,
            nodes,
        })
    }

    /// Encodes the proof in the JSON form [`TscProof::from_json`] reads,
    /// leaving out the defaults
    pub fn to_json(&self) -> String {
        let (target_type, target) = match &self.target {
            TscTarget::BlockHash(h) => (None, serde_json::Value::String(h.encode())),
            TscTarget::MerkleRoot(h) => (
                Some("merkleRoot".to_string()),
                serde_json::Value::String(h.encode()),
            ),
            TscTarget::Header(header) => {
                let mut bytes = Vec::with_capacity(80);
                header
                    .write(&mut bytes)
                    .expect("writing to a Vec cannot fail");
                (
                    Some("header".to_string()),
                    serde_json::Value::String(hex::encode(bytes)),
                )
            }
            TscTarget::Height(h) => (
                Some("height".to_string()),
                serde_json::Value::Number((*h).into()),
            ),
        };
        let json = JsonProof {
            index: self.index,
            tx_or_id: match &self.tx_or_id {
                TxOrId::Id(id) => id.encode(),
                TxOrId::Tx(tx) => {
                    let mut bytes = Vec::new();
                    tx.write(&mut bytes).expect("writing to a Vec cannot fail");
                    hex::encode(bytes)
                }
            },
            target,
            target_type,
            nodes: self
                .nodes
                .iter()
                .map(|n| match n {
                    TscNode::Hash(h) => h.encode(),
                    TscNode::Duplicate => "*".to_string(),
                })
                .collect(),
            proof_type: None,
            composite: None,
        };
        serde_json::to_string(&json).expect("a TSC proof always serialises")
    }

    /// Decodes the binary form from hex
    pub fn from_hex(s: &str) -> Result<TscProof, ChainGangError> {
        let bytes = hex::decode(s).map_err(|e| bad(e.to_string()))?;
        read_exactly::<TscProof>(&bytes)
    }

    /// Encodes the binary form as hex
    pub fn to_hex(&self) -> String {
        let mut bytes = Vec::new();
        self.write(&mut bytes)
            .expect("writing to a Vec cannot fail");
        hex::encode(bytes)
    }
}

/// Reads a `T` that must take all of `bytes`
fn read_exactly<T: Serializable<T>>(bytes: &[u8]) -> Result<T, ChainGangError> {
    let mut reader = bytes;
    let value = T::read(&mut reader)?;
    if !reader.is_empty() {
        return Err(bad(format!("{} bytes left over", reader.len())));
    }
    Ok(value)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonProof {
    index: u64,
    tx_or_id: String,
    target: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_type: Option<String>,
    nodes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    composite: Option<bool>,
}

// Binary flags, as the standard's table gives them
const FLAG_TX: u8 = 0x01;
const TARGET_MASK: u8 = 0x06;
const TARGET_HASH: u8 = 0x00;
const TARGET_HEADER: u8 = 0x02;
const TARGET_MERKLE_ROOT: u8 = 0x04;
const TARGET_HEIGHT: u8 = 0x06;
const FLAG_TREE: u8 = 0x08;
const FLAG_COMPOSITE: u8 = 0x10;
const NODE_HASH: u8 = 0;
const NODE_DUPLICATE: u8 = 1;

impl Serializable<TscProof> for TscProof {
    fn read(reader: &mut dyn Read) -> Result<TscProof, ChainGangError> {
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte)?;
        let flags = byte[0];
        if flags & FLAG_TREE != 0 {
            return Err(bad("Only branch TSC proofs are supported"));
        }
        if flags & FLAG_COMPOSITE != 0 {
            return Err(bad("Composite TSC proofs are not supported"));
        }
        if flags & !(FLAG_TX | TARGET_MASK) != 0 {
            return Err(bad(format!("TSC flags {flags:#04x}")));
        }
        // The index and a height target are 64-bit values, not sizes
        let index = var_int::read_unbounded(reader)?;
        let tx_or_id = if flags & FLAG_TX != 0 {
            let len = var_int::read(reader)?;
            // The buffer grows as the bytes arrive, not to the length the
            // sender declares
            let bytes = read_exact_vec(reader, len, "TSC transaction")?;
            TxOrId::Tx(read_exactly::<Tx>(&bytes)?)
        } else {
            TxOrId::Id(Hash256::read(reader)?)
        };
        let target = match flags & TARGET_MASK {
            TARGET_HASH => TscTarget::BlockHash(Hash256::read(reader)?),
            TARGET_HEADER => TscTarget::Header(BlockHeader::read(reader)?),
            TARGET_MERKLE_ROOT => TscTarget::MerkleRoot(Hash256::read(reader)?),
            _ => TscTarget::Height(var_int::read_unbounded(reader)?),
        };
        let count = var_int::read(reader)?;
        if count > MAX_NODES as u64 {
            return Err(bad(format!("TSC proof with {count} nodes")));
        }
        let mut nodes = Vec::with_capacity(count as usize);
        for _ in 0..count {
            reader.read_exact(&mut byte)?;
            nodes.push(match byte[0] {
                NODE_HASH => TscNode::Hash(Hash256::read(reader)?),
                NODE_DUPLICATE => TscNode::Duplicate,
                t => return Err(bad(format!("TSC node type {t}"))),
            });
        }
        Ok(TscProof {
            index,
            tx_or_id,
            target,
            nodes,
        })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        let target_flag = match self.target {
            TscTarget::BlockHash(_) => TARGET_HASH,
            TscTarget::Header(_) => TARGET_HEADER,
            TscTarget::MerkleRoot(_) => TARGET_MERKLE_ROOT,
            TscTarget::Height(_) => TARGET_HEIGHT,
        };
        let tx_flag = match self.tx_or_id {
            TxOrId::Tx(_) => FLAG_TX,
            TxOrId::Id(_) => 0,
        };
        writer.write_all(&[tx_flag | target_flag])?;
        var_int::write(self.index, writer)?;
        match &self.tx_or_id {
            TxOrId::Id(id) => id.write(writer)?,
            TxOrId::Tx(tx) => {
                let mut bytes = Vec::new();
                tx.write(&mut bytes)?;
                var_int::write(bytes.len() as u64, writer)?;
                writer.write_all(&bytes)?;
            }
        }
        match &self.target {
            TscTarget::BlockHash(h) | TscTarget::MerkleRoot(h) => h.write(writer)?,
            TscTarget::Header(header) => header.write(writer)?,
            TscTarget::Height(h) => var_int::write(*h, writer)?,
        }
        var_int::write(self.nodes.len() as u64, writer)?;
        for node in self.nodes.iter() {
            match node {
                TscNode::Hash(h) => {
                    writer.write_all(&[NODE_HASH])?;
                    h.write(writer)?;
                }
                TscNode::Duplicate => writer.write_all(&[NODE_DUPLICATE])?,
            }
        }
        Ok(())
    }
}
