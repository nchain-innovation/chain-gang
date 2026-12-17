//! BUMP, the BSV Unified Merkle Path format (BRC-74): the merkle paths of
//! one or more transactions in one block

use crate::messages::BlockHeader;
use crate::util::{sha256d, var_int, ChainGangError, Hash256, Serializable};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{self, Read, Write};

/// The most levels a merkle tree can have: a block with 2^64 transactions
pub const MAX_TREE_HEIGHT: usize = 64;

const FLAG_HASH: u8 = 0;
const FLAG_DUPLICATE: u8 = 1;
const FLAG_TXID: u8 = 2;

fn bad(msg: impl Into<String>) -> ChainGangError {
    ChainGangError::BadData(msg.into())
}

/// One node of a [`MerklePath`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerklePathLeaf {
    /// Its position in its level, from the left
    pub offset: u64,
    /// Its hash, or `None` for the last node of a level with an odd number
    /// of nodes, whose sibling is a copy of itself (flag `01`)
    pub hash: Option<Hash256>,
    /// Whether it is the txid of a transaction of interest (flag `02`)
    /// rather than a hash needed only to compute the root
    pub txid: bool,
}

/// A BUMP: the block height and, level by level from the transactions up,
/// the nodes needed to compute the merkle root from each transaction of
/// interest
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerklePath {
    /// The height of the block the transactions are in
    pub block_height: u64,
    /// The nodes at each level, level 0 being the transactions. Its length
    /// is the tree's height.
    pub path: Vec<Vec<MerklePathLeaf>>,
}

/// The parent of `left` and `right`, as the node's merkle tree computes it
fn parent(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(&left.0);
    data[32..].copy_from_slice(&right.0);
    sha256d(&data)
}

impl MerklePath {
    /// Checks what a valid BUMP must hold: a tree height of 1 to
    /// [`MAX_TREE_HEIGHT`], a transaction at level 0, no offset twice in a
    /// level, an offset within its level, and a duplicate only as a right
    /// node (an odd offset), the only place a merkle tree copies a node.
    ///
    /// Unlike `@bsv/sdk`'s constructor, it allows a stored node that no
    /// transaction's path uses. Such a node can change nothing but a root,
    /// which the chain must then confirm.
    pub fn check(&self) -> Result<(), ChainGangError> {
        if self.path.is_empty() || self.path.len() > MAX_TREE_HEIGHT {
            return Err(bad(format!(
                "BUMP tree height {} is not 1 to {MAX_TREE_HEIGHT}",
                self.path.len()
            )));
        }
        if self.path[0].iter().all(|leaf| leaf.hash.is_none()) {
            return Err(bad("BUMP has no hash at level 0"));
        }
        for (height, level) in self.path.iter().enumerate() {
            let width = self.path.len() - height;
            let mut seen = HashMap::with_capacity(level.len());
            for leaf in level {
                if width < 64 && leaf.offset >> width != 0 {
                    return Err(bad(format!(
                        "BUMP offset {} is beyond level {height} of a tree of height {}",
                        leaf.offset,
                        self.path.len()
                    )));
                }
                if seen.insert(leaf.offset, ()).is_some() {
                    return Err(bad(format!(
                        "BUMP offset {} appears twice at level {height}",
                        leaf.offset
                    )));
                }
                if leaf.hash.is_none() && leaf.offset % 2 == 0 {
                    return Err(bad(format!(
                        "BUMP duplicate at even offset {} of level {height}",
                        leaf.offset
                    )));
                }
                if leaf.txid && (height != 0 || leaf.hash.is_none()) {
                    return Err(bad("BUMP txid flag on a node that is not a level-0 hash"));
                }
            }
        }
        Ok(())
    }

    /// Every node the path holds or can compute, level by level: a stored
    /// node, or else the parent of two known children (a duplicate right
    /// child is a copy of the left), as `@bsv/sdk`'s `findOrComputeLeaf`
    /// finds them. `None` is a duplicate. Each level is built once from the
    /// one below, so this is linear in the number of nodes; computing each
    /// node afresh for each transaction made reading a large BUMP quadratic.
    /// [`MerklePath::root`] then walks each level-0 hash to the top, so it
    /// costs level-0 hashes times tree height.
    fn levels(&self) -> Vec<HashMap<u64, Option<Hash256>>> {
        let mut levels: Vec<HashMap<u64, Option<Hash256>>> = Vec::with_capacity(self.path.len());
        for level in self.path.iter() {
            let mut nodes: HashMap<u64, Option<Hash256>> =
                level.iter().map(|leaf| (leaf.offset, leaf.hash)).collect();
            if let Some(below) = levels.last() {
                for (&offset, &hash) in below.iter() {
                    // A left child, which check() makes a hash
                    let (true, Some(left)) = (offset % 2 == 0, hash) else {
                        continue;
                    };
                    let right = match below.get(&(offset | 1)) {
                        Some(Some(right)) => *right,
                        Some(None) => left,
                        None => continue,
                    };
                    nodes
                        .entry(offset >> 1)
                        .or_insert_with(|| Some(parent(&left, &right)));
                }
            }
            levels.push(nodes);
        }
        levels
    }

    /// The root from the level-0 node at `offset` with hash `hash`
    fn root_from(
        &self,
        levels: &[HashMap<u64, Option<Hash256>>],
        offset: u64,
        hash: Hash256,
    ) -> Result<Hash256, ChainGangError> {
        // A block of one transaction, whose root is its txid, as `@bsv/sdk`
        // encodes it: one level holding just that transaction, at offset 0
        if self.path.len() == 1 && self.path[0].len() == 1 && offset == 0 {
            return Ok(hash);
        }
        let mut working = hash;
        for (height, level) in levels.iter().enumerate() {
            let sibling_offset = (offset >> height) ^ 1;
            let sibling = level.get(&sibling_offset).copied().ok_or_else(|| {
                bad(format!(
                    "BUMP lacks the node at offset {sibling_offset} of level {height}"
                ))
            })?;
            working = match sibling {
                None => parent(&working, &working),
                Some(hash) if sibling_offset % 2 == 1 => parent(&working, &hash),
                Some(hash) => parent(&hash, &working),
            };
        }
        Ok(working)
    }

    /// The merkle root this path gives for `txid`, which must be a hash at
    /// level 0. An error if it is not there or a node the path needs is
    /// missing.
    pub fn compute_root(&self, txid: &Hash256) -> Result<Hash256, ChainGangError> {
        self.check()?;
        let leaf = self.path[0]
            .iter()
            .find(|l| l.hash.as_ref() == Some(txid))
            .ok_or_else(|| bad(format!("{} is not in the BUMP", txid.encode())))?;
        self.root_from(&self.levels(), leaf.offset, *txid)
    }

    /// The merkle root of the path: the root every hash at level 0 gives. An
    /// error if they do not all give the same root, as `@bsv/sdk`'s
    /// `MerklePath` constructor rejects such a path, or a node is missing.
    /// It walks every level-0 hash to the top: level-0 hashes times tree
    /// height (at most 64) steps.
    /// [`MerklePath::read`] and [`MerklePath::from_json`] check this, so a
    /// path they return lists in [`MerklePath::txids`] only transactions
    /// with its root.
    pub fn root(&self) -> Result<Hash256, ChainGangError> {
        self.check()?;
        let levels = self.levels();
        let mut root = None;
        for leaf in self.path[0].iter() {
            let Some(hash) = leaf.hash else { continue };
            let this = self.root_from(&levels, leaf.offset, hash)?;
            match root {
                None => root = Some(this),
                Some(r) if r != this => {
                    return Err(bad(format!(
                        "BUMP gives root {} for {} but {} for others",
                        this.encode(),
                        hash.encode(),
                        r.encode()
                    )))
                }
                Some(_) => {}
            }
        }
        // check() requires a hash at level 0
        root.ok_or_else(|| bad("BUMP has no hash at level 0"))
    }

    /// Whether `txid` is in this path with `merkle_root` as its root
    ///
    /// That proves the transaction is in the block only once the caller has
    /// checked, against headers it trusts, that the block at
    /// [`MerklePath::block_height`] has this merkle root.
    pub fn verify(&self, txid: &Hash256, merkle_root: &Hash256) -> Result<(), ChainGangError> {
        let root = self.compute_root(txid)?;
        if root != *merkle_root {
            return Err(bad(format!(
                "BUMP root {} for {} is not the merkle root {}",
                root.encode(),
                txid.encode(),
                merkle_root.encode()
            )));
        }
        Ok(())
    }

    /// [`MerklePath::verify`] against the merkle root of `header`, which the
    /// caller must have from headers it trusts at the path's height
    pub fn verify_header(
        &self,
        txid: &Hash256,
        header: &BlockHeader,
    ) -> Result<(), ChainGangError> {
        self.verify(txid, &header.merkle_root)
    }

    /// The txids flagged as of interest at level 0
    pub fn txids(&self) -> Vec<Hash256> {
        self.path
            .first()
            .into_iter()
            .flatten()
            .filter(|l| l.txid)
            .filter_map(|l| l.hash)
            .collect()
    }

    /// Whether `txid` is a hash at level 0
    pub fn contains(&self, txid: &Hash256) -> bool {
        self.path
            .first()
            .is_some_and(|level| level.iter().any(|l| l.hash.as_ref() == Some(txid)))
    }

    /// Decodes a BUMP from hex
    pub fn from_hex(s: &str) -> Result<MerklePath, ChainGangError> {
        let bytes = hex::decode(s).map_err(|e| bad(e.to_string()))?;
        let mut reader = &bytes[..];
        let path = MerklePath::read(&mut reader)?;
        if !reader.is_empty() {
            return Err(bad(format!("{} bytes after the BUMP", reader.len())));
        }
        Ok(path)
    }

    /// Encodes the BUMP as hex. An error for a path [`MerklePath::read`]
    /// would reject: one that fails [`MerklePath::check`] or whose leaves
    /// give different roots.
    pub fn to_hex(&self) -> Result<String, ChainGangError> {
        self.root()?;
        let mut bytes = Vec::new();
        self.write_unchecked(&mut bytes)?;
        Ok(hex::encode(bytes))
    }

    /// Decodes the JSON encoding: `{"blockHeight": n, "path": [[{"offset":
    /// n, "hash": hex, "txid": bool, "duplicate": bool}]]}`, hashes in the
    /// usual reversed hex
    pub fn from_json(s: &str) -> Result<MerklePath, ChainGangError> {
        let json: JsonPath = serde_json::from_str(s)?;
        let path = json
            .path
            .into_iter()
            .map(|level| {
                level
                    .into_iter()
                    .map(|leaf| {
                        let duplicate = leaf.duplicate.unwrap_or(false);
                        let hash = match (&leaf.hash, duplicate) {
                            (Some(h), false) => Some(Hash256::decode(h)?),
                            (None, true) => None,
                            _ => {
                                return Err(bad(
                                    "A BUMP leaf needs a hash or duplicate: true, not both",
                                ))
                            }
                        };
                        Ok(MerklePathLeaf {
                            offset: leaf.offset,
                            hash,
                            txid: leaf.txid.unwrap_or(false),
                        })
                    })
                    .collect::<Result<Vec<_>, ChainGangError>>()
            })
            .collect::<Result<Vec<_>, ChainGangError>>()?;
        let path = MerklePath {
            block_height: json.block_height,
            path,
        };
        path.root()?;
        Ok(path)
    }

    /// Encodes the BUMP as JSON, as [`MerklePath::from_json`] reads it. An
    /// error for a path it would reject, as [`MerklePath::to_hex`].
    pub fn to_json(&self) -> Result<String, ChainGangError> {
        self.root()?;
        let json = JsonPath {
            block_height: self.block_height,
            path: self
                .path
                .iter()
                .map(|level| {
                    level
                        .iter()
                        .map(|leaf| JsonLeaf {
                            offset: leaf.offset,
                            hash: leaf.hash.map(|h| h.encode()),
                            txid: leaf.txid.then_some(true),
                            duplicate: leaf.hash.is_none().then_some(true),
                        })
                        .collect()
                })
                .collect(),
        };
        Ok(serde_json::to_string(&json)?)
    }

    /// The binary form, for a path already checked
    fn write_unchecked(&self, writer: &mut dyn Write) -> io::Result<()> {
        // check() keeps the height to 1..=64
        let height = u8::try_from(self.path.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "BUMP tree height"))?;
        var_int::write(self.block_height, writer)?;
        writer.write_all(&[height])?;
        for level in self.path.iter() {
            var_int::write(level.len() as u64, writer)?;
            for leaf in level {
                var_int::write(leaf.offset, writer)?;
                match (&leaf.hash, leaf.txid) {
                    (None, _) => writer.write_all(&[FLAG_DUPLICATE])?,
                    (Some(hash), txid) => {
                        writer.write_all(&[if txid { FLAG_TXID } else { FLAG_HASH }])?;
                        hash.write(writer)?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonPath {
    block_height: u64,
    path: Vec<Vec<JsonLeaf>>,
}

#[derive(Serialize, Deserialize)]
struct JsonLeaf {
    offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    txid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duplicate: Option<bool>,
}

impl Serializable<MerklePath> for MerklePath {
    /// Reads the binary form and checks it as [`MerklePath::root`] does.
    ///
    /// Nothing limits a BUMP's size but the input. A leaf takes 2 bytes on
    /// the wire and about 48 in memory, so reading can take some 45 times
    /// the input's size before a bad BUMP is rejected: a caller reading
    /// BUMPs or BEEFs from others should cap the input it accepts.
    fn read(reader: &mut dyn Read) -> Result<MerklePath, ChainGangError> {
        // Heights and offsets are 64-bit values, not sizes, so they are
        // read in full; counts are bounded as the node bounds them
        let block_height = var_int::read_unbounded(reader)?;
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte)?;
        let tree_height = usize::from(byte[0]);
        if tree_height == 0 || tree_height > MAX_TREE_HEIGHT {
            return Err(bad(format!(
                "BUMP tree height {tree_height} is not 1 to {MAX_TREE_HEIGHT}"
            )));
        }
        let mut path = Vec::with_capacity(tree_height);
        for _ in 0..tree_height {
            let n = var_int::read(reader)?;
            // Each leaf takes at least 2 bytes, so a count can only be as
            // large as the data; cap the allocation rather than trust it
            let mut level = Vec::with_capacity(usize::try_from(n.min(1024)).unwrap_or(1024));
            for _ in 0..n {
                let offset = var_int::read_unbounded(reader)?;
                reader.read_exact(&mut byte)?;
                let (hash, txid) = match byte[0] {
                    FLAG_HASH => (Some(Hash256::read(reader)?), false),
                    FLAG_DUPLICATE => (None, false),
                    FLAG_TXID => (Some(Hash256::read(reader)?), true),
                    flag => return Err(bad(format!("BUMP leaf flag {flag:#04x}"))),
                };
                level.push(MerklePathLeaf { offset, hash, txid });
            }
            path.push(level);
        }
        let path = MerklePath { block_height, path };
        path.root()?;
        Ok(path)
    }

    /// Writes the binary form. An `InvalidData` error, with nothing
    /// written, for a path [`MerklePath::read`] would reject.
    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        self.root()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        self.write_unchecked(writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BRC-74's example: block 813,706, three transactions of interest
    const BUMP_HEX: &str = "fe8a6a0c000c04fde80b0011774f01d26412f0d16ea3f0447be0b5ebec67b0782e321a7a01cbdf7f734e30fde90b02004e53753e3fe4667073063a17987292cfdea278824e9888e52180581d7188d8fdea0b025e441996fc53f0191d649e68a200e752fb5f39e0d5617083408fa179ddc5c998fdeb0b010001fdfb020101fd7c010093b3efca9b77ddec914f8effac691ecb54e2c81d0ab81cbc4c4b93befe418e8501bf01015e005881826eb6973c54003a02118fe270f03d46d02681c8bc71cd44c613e86302f8012e00e07a2bb8bb75e5accff266022e1e5e6e7b4d6d943a04faadcf2ab4a22f796ff30116008120cafa17309c0bb0e0ffce835286b3a2dcae48e4497ae2d2b7ced4f051507d010a00502e59ac92f46543c23006bff855d96f5e648043f0fb87a7a5949e6a9bebae430104001ccd9f8f64f4d0489b30cc815351cf425e0e78ad79a589350e4341ac165dbe45010301010000af8764ce7e1cc132ab5ed2229a005c87201c9a5ee15c0f91dd53eff31ab30cd4";
    const ROOT: &str = "57aab6e6fb1b697174ffb64e062c4728f2ffd33ddcfa02a43b64d8cd29b483b4";
    const TXIDS: [&str; 3] = [
        "304e737fdfcb017a1a322e78b067ecebb5e07b44f0a36ed1f01264d2014f7711",
        "d888711d588021e588984e8278a2decf927298173a06737066e43f3e75534e00",
        "98c9c5dd79a18f40837061d5e0395ffb52e700a2689e641d19f053fc9619445e",
    ];

    fn h(s: &str) -> Hash256 {
        Hash256::decode(s).unwrap()
    }

    #[test]
    fn the_brc_74_example_gives_its_root() {
        let bump = MerklePath::from_hex(BUMP_HEX).unwrap();
        assert_eq!(bump.block_height, 813_706);
        assert_eq!(bump.path.len(), 12);
        assert!(bump.path[1].is_empty());
        for txid in TXIDS {
            assert_eq!(bump.compute_root(&h(txid)).unwrap(), h(ROOT), "{txid}");
            bump.verify(&h(txid), &h(ROOT)).unwrap();
        }
        assert_eq!(bump.txids(), vec![h(TXIDS[1]), h(TXIDS[2])]);
        assert_eq!(bump.to_hex().unwrap(), BUMP_HEX);
    }

    #[test]
    fn json_round_trips_and_matches_the_binary() {
        let bump = MerklePath::from_hex(BUMP_HEX).unwrap();
        let json = bump.to_json().unwrap();
        assert_eq!(MerklePath::from_json(&json).unwrap(), bump);
        assert!(
            json.starts_with(r#"{"blockHeight":813706,"path":[[{"offset":3048,"hash":"304e737f"#)
        );
        assert!(json.contains(r#"{"offset":3051,"duplicate":true}"#));
        assert!(json.contains(r#""txid":true"#));
    }

    #[test]
    fn a_wrong_root_or_txid_fails() {
        let bump = MerklePath::from_hex(BUMP_HEX).unwrap();
        assert!(bump.verify(&h(TXIDS[0]), &h(TXIDS[1])).is_err());
        assert!(bump.compute_root(&h(ROOT)).is_err());
    }

    #[test]
    fn a_tampered_node_changes_the_root() {
        let mut bump = MerklePath::from_hex(BUMP_HEX).unwrap();
        bump.path[3][0].hash = Some(Hash256([9; 32]));
        assert_ne!(bump.compute_root(&h(TXIDS[0])).unwrap(), h(ROOT));
    }

    #[test]
    fn a_bump_whose_leaves_give_different_roots_is_rejected() {
        assert_eq!(
            MerklePath::from_hex(BUMP_HEX).unwrap().root().unwrap(),
            h(ROOT)
        );
        // Four transactions, with a stored level-1 node that is not the
        // parent of the last two: the first two give a root from it, the
        // last two from their own parent
        let hashes = [1u8, 2, 3, 4].map(|b| Hash256([b; 32]));
        let leaf = |offset, hash| MerklePathLeaf {
            offset,
            hash: Some(hash),
            txid: true,
        };
        let mut bump = MerklePath {
            block_height: 1,
            path: vec![
                (0..4).map(|i| leaf(i, hashes[i as usize])).collect(),
                vec![MerklePathLeaf {
                    offset: 1,
                    hash: Some(parent(&hashes[2], &hashes[3])),
                    txid: false,
                }],
            ],
        };
        bump.root().unwrap();
        bump.path[1][0].hash = Some(Hash256([9; 32]));
        let err = bump.root().unwrap_err();
        assert!(err.to_string().contains("for others"), "{err}");
        // Nor is it written, as it could not be read back
        assert!(bump.to_hex().is_err());
        assert!(bump.to_json().is_err());
        let mut bytes = Vec::new();
        assert!(bump.write(&mut bytes).is_err());
        assert!(bytes.is_empty());
    }

    /// Each node is computed once: reading a BUMP of 16,384 level-0 hashes,
    /// and no others, used to take minutes, as every hash recomputed the
    /// nodes above it. Now it is hashes times tree height.
    #[test]
    fn a_large_bump_does_not_recompute_nodes() {
        const HEIGHT: usize = 14;
        let hashes: Vec<Hash256> = (0..1u64 << HEIGHT)
            .map(|i| {
                let mut h = [0u8; 32];
                h[..8].copy_from_slice(&i.to_le_bytes());
                Hash256(h)
            })
            .collect();
        let mut level = hashes.clone();
        while level.len() > 1 {
            level = level.chunks(2).map(|p| parent(&p[0], &p[1])).collect();
        }
        let mut path = vec![vec![]; HEIGHT];
        path[0] = hashes
            .iter()
            .enumerate()
            .map(|(i, hash)| MerklePathLeaf {
                offset: i as u64,
                hash: Some(*hash),
                txid: false,
            })
            .collect();
        let bump = MerklePath {
            block_height: 1,
            path,
        };
        let hex = bump.to_hex().unwrap();
        let start = std::time::Instant::now();
        let read = MerklePath::from_hex(&hex).unwrap();
        // Linear takes well under a second, even unoptimised
        assert!(
            start.elapsed() < std::time::Duration::from_secs(30),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(read.root().unwrap(), level[0]);
        assert_eq!(read.compute_root(&hashes[12_345]).unwrap(), level[0]);
    }

    #[test]
    fn a_missing_node_is_an_error() {
        let mut bump = MerklePath::from_hex(BUMP_HEX).unwrap();
        bump.path[5].clear();
        assert!(bump.compute_root(&h(TXIDS[0])).is_err());
    }

    #[test]
    fn a_single_transaction_block_has_its_txid_as_root() {
        // As `@bsv/sdk` encodes it: one level holding only the transaction
        let a = Hash256([1; 32]);
        let b = Hash256([2; 32]);
        let single = MerklePath {
            block_height: 0,
            path: vec![vec![MerklePathLeaf {
                offset: 0,
                hash: Some(a),
                txid: true,
            }]],
        };
        assert_eq!(single.compute_root(&a).unwrap(), a);
        // Only at offset 0: a lone right-hand node lacks its sibling
        let mut right = single.clone();
        right.path[0][0].offset = 1;
        let err = right.compute_root(&a).unwrap_err().to_string();
        assert!(err.contains("lacks the node at offset 0"), "{err}");
        assert!(right.to_hex().is_err());
        let bump = MerklePath {
            block_height: 1,
            path: vec![vec![
                MerklePathLeaf {
                    offset: 0,
                    hash: Some(a),
                    txid: true,
                },
                MerklePathLeaf {
                    offset: 1,
                    hash: Some(b),
                    txid: false,
                },
            ]],
        };
        assert_eq!(bump.compute_root(&a).unwrap(), parent(&a, &b));
        assert_eq!(bump.compute_root(&b).unwrap(), parent(&a, &b));
    }

    #[test]
    fn malformed_paths_are_rejected() {
        let a = Some(Hash256([1; 32]));
        let leaf = |offset, hash| MerklePathLeaf {
            offset,
            hash,
            txid: false,
        };
        for (path, what) in [
            (vec![], "empty"),
            (vec![vec![leaf(0, None), leaf(1, None)]], "no hash"),
            (vec![vec![leaf(0, a), leaf(0, a)]], "offset twice"),
            (
                vec![vec![leaf(0, None), leaf(1, a)]],
                "duplicate on the left",
            ),
            (vec![vec![leaf(2, a)]], "offset beyond the level"),
            (vec![vec![leaf(0, a)]; 65], "too high"),
        ] {
            let bump = MerklePath {
                block_height: 1,
                path,
            };
            assert!(bump.check().is_err(), "{what}");
            assert!(bump.to_hex().is_err(), "{what}");
        }
        // A level-1 txid flag
        let bump = MerklePath {
            block_height: 1,
            path: vec![
                vec![leaf(0, a), leaf(1, a)],
                vec![MerklePathLeaf {
                    offset: 1,
                    hash: a,
                    txid: true,
                }],
            ],
        };
        assert!(bump.check().is_err());
        // Unknown flags and trailing bytes
        assert!(MerklePath::from_hex("010100000300").is_err());
        assert!(MerklePath::from_hex(&format!("{BUMP_HEX}00")).is_err());
        assert!(MerklePath::from_hex(&BUMP_HEX[..BUMP_HEX.len() - 2]).is_err());
    }

    fn leaf(offset: u64, hash: Hash256, txid: bool) -> MerklePathLeaf {
        MerklePathLeaf {
            offset,
            hash: Some(hash),
            txid,
        }
    }

    /// A BUMP whose leaves give different roots is refused when read, in
    /// either form, not only when written
    #[test]
    fn reading_refuses_a_bump_with_two_roots() {
        let hashes = [1u8, 2, 3, 4].map(|b| Hash256([b; 32]));
        let bump = MerklePath {
            block_height: 1,
            path: vec![
                (0..4).map(|i| leaf(i, hashes[i as usize], true)).collect(),
                vec![leaf(1, Hash256([9; 32]), false)],
            ],
        };
        bump.check().unwrap();
        assert!(bump.root().is_err());
        let mut bytes = Vec::new();
        bump.write_unchecked(&mut bytes).unwrap();
        let err = MerklePath::from_hex(&hex::encode(&bytes)).unwrap_err();
        assert!(err.to_string().contains("for others"), "{err}");
        let leaves: Vec<String> = (0..4)
            .map(|i| {
                format!(
                    r#"{{"offset":{i},"hash":"{}","txid":true}}"#,
                    hashes[i].encode()
                )
            })
            .collect();
        let json = format!(
            r#"{{"blockHeight":1,"path":[[{}],[{{"offset":1,"hash":"{}"}}]]}}"#,
            leaves.join(","),
            Hash256([9; 32]).encode()
        );
        let err = MerklePath::from_json(&json).unwrap_err();
        assert!(err.to_string().contains("for others"), "{err}");
    }

    /// A JSON leaf is a hash or a duplicate, never both
    #[test]
    fn a_json_leaf_with_a_hash_and_duplicate_is_refused() {
        let hash = Hash256([1; 32]).encode();
        let json = |second: &str| {
            format!(
                r#"{{"blockHeight":1,"path":[[{{"offset":0,"hash":"{hash}","txid":true}},{second}]]}}"#
            )
        };
        MerklePath::from_json(&json(r#"{"offset":1,"duplicate":true}"#)).unwrap();
        let err = MerklePath::from_json(&json(&format!(
            r#"{{"offset":1,"hash":"{hash}","duplicate":true}}"#
        )))
        .unwrap_err();
        assert!(err.to_string().contains("not both"), "{err}");
    }

    /// compute_root checks the path first: an offset twice in a level is an
    /// error, even where the path would still give a root
    #[test]
    fn compute_root_checks_the_path() {
        let (a, b) = (Hash256([1; 32]), Hash256([2; 32]));
        let mut bump = MerklePath {
            block_height: 1,
            path: vec![vec![leaf(0, a, true), leaf(1, b, false)]],
        };
        assert_eq!(bump.compute_root(&a).unwrap(), parent(&a, &b));
        bump.path[0].push(leaf(1, b, false));
        let err = bump.compute_root(&a).unwrap_err();
        assert!(err.to_string().contains("twice"), "{err}");
    }

    /// A tree of 64 levels, the most a block can have, with a transaction
    /// at offset 0 and each sibling stored
    fn tallest(levels: usize) -> MerklePath {
        let mut path = vec![vec![
            leaf(0, Hash256([1; 32]), true),
            leaf(1, Hash256([2; 32]), false),
        ]];
        for level in 1..levels {
            path.push(vec![leaf(1, Hash256([level as u8 + 2; 32]), false)]);
        }
        MerklePath {
            block_height: 1,
            path,
        }
    }

    #[test]
    fn a_bump_may_have_64_levels_and_no_more() {
        let bump = tallest(MAX_TREE_HEIGHT);
        let root = bump.root().unwrap();
        let hex = bump.to_hex().unwrap();
        assert_eq!(&hex[2..4], "40");
        assert_eq!(MerklePath::from_hex(&hex).unwrap().root().unwrap(), root);
        let err = tallest(MAX_TREE_HEIGHT + 1).check().unwrap_err();
        assert!(err.to_string().contains("not 1 to 64"), "{err}");
        // The binary form's tree height byte, 65
        let err = MerklePath::from_hex(&format!("0141{}", &hex[4..])).unwrap_err();
        assert!(err.to_string().contains("tree height 65"), "{err}");
        // In a tree of 64 levels, level 1 holds 2^63 nodes
        let mut bump = tallest(MAX_TREE_HEIGHT);
        bump.path[1].push(leaf((1 << 63) - 1, Hash256([7; 32]), false));
        bump.check().unwrap();
        // Offsets and heights past 32 bits are written and read back
        bump.block_height = u64::MAX;
        assert_eq!(MerklePath::from_hex(&bump.to_hex().unwrap()).unwrap(), bump);
        bump.path[1][1].offset = 1 << 63;
        let err = bump.check().unwrap_err();
        assert!(err.to_string().contains("is beyond level 1"), "{err}");
    }
}
