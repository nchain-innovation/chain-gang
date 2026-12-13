use crate::messages::block_header::BlockHeader;
use crate::messages::message::Payload;
use crate::util::{
    bounded_capacity, read_exact_vec, sha256d, var_int, ChainGangError, Hash256, Serializable,
};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use hex;
use std::fmt;
use std::io;
use std::io::{Read, Write};

/// A block header and partial merkle tree for SPV nodes to validate transactions
#[derive(Default, PartialEq, Eq, Hash, Clone)]
pub struct MerkleBlock {
    /// Block header
    pub header: BlockHeader,
    /// Number of transactions in the block
    pub total_transactions: u32,
    /// Hashes in depth-first order
    pub hashes: Vec<Hash256>,
    /// Bit vector used to assign hashes to nodes in the partial merkle tree
    pub flags: Vec<u8>,
}

impl MerkleBlock {
    /// Validates the merkle block and partial merkle tree and returns the set of matched transactions
    pub fn validate(&self) -> Result<Vec<Hash256>, ChainGangError> {
        let (merkle_root, matches) = self.extract_matches()?;
        if merkle_root != self.header.merkle_root {
            return Err(ChainGangError::BadData(
                "Merkle root doesn't match".to_string(),
            ));
        }
        Ok(matches)
    }

    /// Walks the partial merkle tree and returns the merkle root it computes and
    /// the matched transactions, like the node's `CPartialMerkleTree::ExtractMatches`
    fn extract_matches(&self) -> Result<(Hash256, Vec<Hash256>), ChainGangError> {
        if self.total_transactions == 0 {
            return Err(ChainGangError::BadData("No transactions".to_string()));
        }

        // Node counts are u64, not usize: a tree over u32::MAX transactions has
        // about 2^33 nodes, which a 32-bit usize cannot hold
        let mut preorder_node: u64 = 0;
        let mut flag_bits_used = 0;
        let mut hashes_used = 0;
        let mut matches = Vec::new();
        let tree_depth = tree_depth(self.total_transactions);
        let mut row_len = u64::from(self.total_transactions);
        let mut total_nodes = row_len;
        while row_len > 1 {
            row_len = row_len.div_ceil(2);
            total_nodes += row_len;
        }

        let merkle_root = self.traverse(
            &mut preorder_node,
            &mut flag_bits_used,
            &mut hashes_used,
            0,
            tree_depth,
            total_nodes,
            &mut matches,
        )?;

        if hashes_used < self.hashes.len() {
            return Err(ChainGangError::BadData(
                "Not all hashes consumed".to_string(),
            ));
        }

        if preorder_node < total_nodes {
            return Err(ChainGangError::BadData(
                "Not all nodes consumed".to_string(),
            ));
        }

        if flag_bits_used.div_ceil(8) < self.flags.len() {
            return Err(ChainGangError::BadData(
                "Not all flag bits consumed".to_string(),
            ));
        }

        Ok((merkle_root, matches))
    }

    // Disabling this clippy warning as there is not much we can do about too many arguments here
    #[allow(clippy::too_many_arguments)]
    fn traverse(
        &self,
        preorder_node: &mut u64,
        flag_bits_used: &mut usize,
        hashes_used: &mut usize,
        depth: usize,
        tree_depth: usize,
        total_nodes: u64,
        matches: &mut Vec<Hash256>,
    ) -> Result<Hash256, ChainGangError> {
        let flag = self.consume_flag(flag_bits_used)?;
        if flag == 0 {
            *preorder_node += (1u64 << (tree_depth - depth + 1)) - 1;
            let hash = self.consume_hash(hashes_used)?;
            Ok(hash)
        } else if depth == tree_depth {
            *preorder_node += 1;
            let hash = self.consume_hash(hashes_used)?;
            matches.push(hash);
            Ok(hash)
        } else {
            *preorder_node += 1;
            let left = self.traverse(
                preorder_node,
                flag_bits_used,
                hashes_used,
                depth + 1,
                tree_depth,
                total_nodes,
                matches,
            )?;
            if *preorder_node >= total_nodes {
                let mut concat = Vec::with_capacity(64);
                concat.extend_from_slice(&left.0);
                concat.extend_from_slice(&left.0);
                Ok(sha256d(&concat))
            } else {
                let right = self.traverse(
                    preorder_node,
                    flag_bits_used,
                    hashes_used,
                    depth + 1,
                    tree_depth,
                    total_nodes,
                    matches,
                )?;
                if left == right {
                    Err(ChainGangError::BadData(
                        "Duplicate transactions".to_string(),
                    ))
                } else {
                    let mut concat = Vec::with_capacity(64);
                    concat.extend_from_slice(&left.0);
                    concat.extend_from_slice(&right.0);
                    Ok(sha256d(&concat))
                }
            }
        }
    }

    fn consume_flag(&self, flag_bits_used: &mut usize) -> Result<u8, ChainGangError> {
        if *flag_bits_used / 8 >= self.flags.len() {
            return Err(ChainGangError::BadData("Not enough flag bits".to_string()));
        }
        let flag = (self.flags[*flag_bits_used / 8] >> (*flag_bits_used % 8)) & 1;
        *flag_bits_used += 1;
        Ok(flag)
    }

    fn consume_hash(&self, hashes_used: &mut usize) -> Result<Hash256, ChainGangError> {
        if *hashes_used >= self.hashes.len() {
            return Err(ChainGangError::BadData("Not enough hashes".to_string()));
        }
        let hash = self.hashes[*hashes_used];
        *hashes_used += 1;
        Ok(hash)
    }
}

/// Height of the merkle tree over `total_transactions` leaves: the smallest `h`
/// with `2^h >= total_transactions`.
///
/// This is the node's `while (CalcTreeWidth(nHeight) > 1) nHeight++` loop for
/// counts up to 2^31. Above that the node's `unsigned int` arithmetic in
/// `CalcTreeWidth` wraps and its loop stops early; this returns the true
/// height (32), as the loop does in 64 bits. Such a block would be over 100 GB.
/// It is computed in integers, because an `f32` logarithm is wrong for some
/// counts above 2^21.
fn tree_depth(total_transactions: u32) -> usize {
    u64::from(total_transactions)
        .next_power_of_two()
        .trailing_zeros() as usize
}

impl Serializable<MerkleBlock> for MerkleBlock {
    fn read(reader: &mut dyn Read) -> Result<MerkleBlock, ChainGangError> {
        let header = BlockHeader::read(reader)?;
        let total_transactions = reader.read_u32::<LittleEndian>()?;
        let num_hashes = var_int::read(reader)?;
        let mut hashes = Vec::with_capacity(bounded_capacity(num_hashes));
        for _i in 0..num_hashes {
            hashes.push(Hash256::read(reader)?);
        }
        let flags_len = var_int::read(reader)?;
        let flags = read_exact_vec(reader, flags_len, "merkle block flags")?;
        Ok(MerkleBlock {
            header,
            total_transactions,
            hashes,
            flags,
        })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        self.header.write(writer)?;
        writer.write_u32::<LittleEndian>(self.total_transactions)?;
        var_int::write(self.hashes.len() as u64, writer)?;
        for hash in self.hashes.iter() {
            hash.write(writer)?;
        }
        var_int::write(self.flags.len() as u64, writer)?;
        writer.write_all(&self.flags)?;
        Ok(())
    }
}

impl Payload<MerkleBlock> for MerkleBlock {
    fn size(&self) -> usize {
        self.header.size()
            + 4
            + var_int::size(self.hashes.len() as u64)
            + self.hashes.len() * 32
            + var_int::size(self.flags.len() as u64)
            + self.flags.len()
    }
}

impl fmt::Debug for MerkleBlock {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("MerkleBlock")
            .field("header", &self.header)
            .field("total_transactions", &self.total_transactions)
            .field("hashes", &self.hashes)
            .field("flags", &hex::encode(&self.flags))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex;
    use std::io::Cursor;

    #[test]
    fn read_bytes() {
        let b = hex::decode("0100000082bb869cf3a793432a66e826e05a6fc37469f8efb7421dc880670100000000007f16c5962e8bd963659c793ce370d95f093bc7e367117b3c30c1f8fdd0d9728776381b4d4c86041b554b852907000000043612262624047ee87660be1a707519a443b1c1ce3d248cbfc6c15870f6c5daa2019f5b01d4195ecbc9398fbf3c3b1fa9bb3183301d7a1fb3bd174fcfa40a2b6541ed70551dd7e841883ab8f0b16bf04176b7d1480e4f0af9f3d4c3595768d06820d2a7bc994987302e5b1ac80fc425fe25f8b63169ea78e68fbaaefa59379bbf011d".as_bytes()).unwrap();
        let p = MerkleBlock::read(&mut Cursor::new(&b)).unwrap();
        assert!(p.header.version == 1);
        let prev_hash = "82bb869cf3a793432a66e826e05a6fc37469f8efb7421dc88067010000000000";
        assert!(p.header.prev_hash.0.to_vec() == hex::decode(prev_hash).unwrap());
        let merkle_root = "7f16c5962e8bd963659c793ce370d95f093bc7e367117b3c30c1f8fdd0d97287";
        assert!(p.header.merkle_root.0.to_vec() == hex::decode(merkle_root).unwrap());
        assert!(p.header.timestamp == 1293629558);
        assert!(p.total_transactions == 7);
        assert!(p.hashes.len() == 4);
        let hash1 = "3612262624047ee87660be1a707519a443b1c1ce3d248cbfc6c15870f6c5daa2";
        assert!(p.hashes[0].0.to_vec() == hex::decode(hash1).unwrap());
        let hash2 = "019f5b01d4195ecbc9398fbf3c3b1fa9bb3183301d7a1fb3bd174fcfa40a2b65";
        assert!(p.hashes[1].0.to_vec() == hex::decode(hash2).unwrap());
        let hash3 = "41ed70551dd7e841883ab8f0b16bf04176b7d1480e4f0af9f3d4c3595768d068";
        assert!(p.hashes[2].0.to_vec() == hex::decode(hash3).unwrap());
        let hash4 = "20d2a7bc994987302e5b1ac80fc425fe25f8b63169ea78e68fbaaefa59379bbf";
        assert!(p.hashes[3].0.to_vec() == hex::decode(hash4).unwrap());
        assert!(p.flags.len() == 1 && p.flags[0] == 29);
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let p = MerkleBlock {
            header: BlockHeader {
                version: 12345,
                prev_hash: Hash256::decode(
                    "7766009988776600998877660099887766009988776600998877660099887766",
                )
                .unwrap(),
                merkle_root: Hash256::decode(
                    "2211554433221155443322115544332211554433221155443322115544332211",
                )
                .unwrap(),
                timestamp: 66,
                bits: 4488,
                nonce: 9999,
            },
            total_transactions: 14,
            hashes: vec![Hash256([1; 32]), Hash256([3; 32]), Hash256([5; 32])],
            flags: vec![24, 125, 199],
        };
        p.write(&mut v).unwrap();
        assert!(v.len() == p.size());
        assert!(MerkleBlock::read(&mut Cursor::new(&v)).unwrap() == p);
    }

    #[test]
    fn validate() {
        // Valid merkle block with 7 transactions
        let b = hex::decode("0100000082bb869cf3a793432a66e826e05a6fc37469f8efb7421dc880670100000000007f16c5962e8bd963659c793ce370d95f093bc7e367117b3c30c1f8fdd0d9728776381b4d4c86041b554b852907000000043612262624047ee87660be1a707519a443b1c1ce3d248cbfc6c15870f6c5daa2019f5b01d4195ecbc9398fbf3c3b1fa9bb3183301d7a1fb3bd174fcfa40a2b6541ed70551dd7e841883ab8f0b16bf04176b7d1480e4f0af9f3d4c3595768d06820d2a7bc994987302e5b1ac80fc425fe25f8b63169ea78e68fbaaefa59379bbf011d".as_bytes()).unwrap();
        let p = MerkleBlock::read(&mut Cursor::new(&b)).unwrap();
        assert!(p.validate().unwrap().len() == 1);

        // Not enough hashes
        let mut p2 = p.clone();
        p2.hashes.truncate(p.hashes.len() - 1);
        assert!(p2.validate().is_err());

        // Too many hashes
        let mut p2 = p.clone();
        p2.hashes.push(Hash256([0; 32]));
        assert!(p2.validate().is_err());

        // Not enough flags
        let mut p2 = p.clone();
        p2.flags = vec![];
        assert!(p2.validate().is_err());

        // Too many flags
        let mut p2 = p.clone();
        p2.flags.push(0);
        assert!(p2.validate().is_err());

        // Merkle root doesn't match
        let mut p2 = p.clone();
        p2.hashes[0] = Hash256([1; 32]);
        assert!(p2.validate().is_err());
    }

    #[test]
    fn duplicate_branches_are_rejected() {
        // CVE-2012-2459: two identical siblings hash to the same root as one
        // duplicated node, so the node rejects them
        let a = Hash256([1; 32]);
        let mb = MerkleBlock {
            header: header_with_root(hash(&a, &a)),
            total_transactions: 2,
            hashes: vec![a, a],
            flags: vec![0b111],
        };
        assert!(mb.validate().is_err());
        // The same root from one transaction is fine
        let mb = MerkleBlock {
            header: header_with_root(a),
            total_transactions: 1,
            hashes: vec![a],
            flags: vec![1],
        };
        assert_eq!(mb.validate().unwrap(), vec![a]);
    }

    #[test]
    fn zero_transactions_is_rejected() {
        let a = Hash256([1; 32]);
        for flags in [vec![0], vec![1]] {
            let mb = MerkleBlock {
                header: header_with_root(a),
                total_transactions: 0,
                hashes: vec![a],
                flags,
            };
            assert!(mb.validate().is_err());
        }
    }

    #[test]
    fn incomplete_tree() {
        let hash1 = Hash256([1; 32]);
        let hash2 = Hash256([2; 32]);
        let hash3 = Hash256([3; 32]);
        let hash4 = Hash256([4; 32]);
        let right = hash(&hash(&hash2, &hash3), &hash4);
        let merkle_root = hash(&hash1, &hash(&right, &right));
        let header = BlockHeader {
            version: 12345,
            prev_hash: Hash256([0; 32]),
            merkle_root,
            timestamp: 66,
            bits: 4488,
            nonce: 9999,
        };
        let merkle_block = MerkleBlock {
            header,
            total_transactions: 11,
            hashes: vec![hash1, hash2, hash3, hash4],
            flags: vec![0x5d],
        };
        assert!(merkle_block.validate().is_ok());
    }

    /// Width of the tree at `height`, as the node's `CalcTreeWidth` read in
    /// 64 bits. The node's is 32-bit and wraps for `n > 2^31`, so above that
    /// this is the true width, not the node's.
    fn node_width(n: u32, height: u32) -> u64 {
        (u64::from(n) + (1u64 << height) - 1) >> height
    }

    /// Height of the tree, as the node's loop in `merkleblock.cpp` computes it
    /// with [`node_width`]
    fn node_height(n: u32) -> u32 {
        let mut height = 0;
        while node_width(n, height) > 1 {
            height += 1;
        }
        height
    }

    #[test]
    fn tree_depth_matches_node() {
        let mut counts: Vec<u32> = (1..=4096).collect();
        for k in 1..32 {
            let p = 1u32 << k;
            counts.extend([p - 1, p, p + 1]);
        }
        counts.extend([2_097_153, 2_097_154, 4_194_305, 16_777_217, u32::MAX]);
        for n in counts {
            assert_eq!(tree_depth(n), node_height(n) as usize, "n = {n}");
        }
    }

    fn header_with_root(merkle_root: Hash256) -> BlockHeader {
        BlockHeader {
            version: 1,
            prev_hash: Hash256([0; 32]),
            merkle_root,
            timestamp: 0,
            bits: 0,
            nonce: 0,
        }
    }

    #[test]
    fn validate_root_only_in_large_trees() {
        // A single unmatched root hash covers the whole tree
        let root = Hash256([9; 32]);
        for n in [2_097_152, 2_097_153, 4_194_305, 16_777_217, u32::MAX] {
            let mb = MerkleBlock {
                header: header_with_root(root),
                total_transactions: n,
                hashes: vec![root],
                flags: vec![0],
            };
            assert_eq!(mb.validate().unwrap(), Vec::<Hash256>::new(), "n = {n}");
        }
    }

    #[test]
    fn validate_last_transaction_in_large_trees() {
        // n = 2^k + 1: the last transaction sits alone in the right half, and
        // each node on its path is hashed with itself
        for k in [21u32, 24] {
            let n = (1u32 << k) + 1;
            let left = Hash256([7; 32]);
            let last = Hash256([8; 32]);
            let mut right = last;
            for _ in 0..k {
                right = hash(&right, &right);
            }
            let root = hash(&left, &right);
            // Flags: root 1, left half 0, then 1 for each of the k + 1 nodes
            // down to the last transaction
            let mut bits = vec![true, false];
            bits.extend(std::iter::repeat_n(true, k as usize + 1));
            let mb = MerkleBlock {
                header: header_with_root(root),
                total_transactions: n,
                hashes: vec![left, last],
                flags: pack_bits(&bits),
            };
            assert_eq!(mb.validate().unwrap(), vec![last], "n = {n}");
        }
    }

    fn pack_bits(bits: &[bool]) -> Vec<u8> {
        let mut flags = vec![0u8; bits.len().div_ceil(8)];
        for (i, bit) in bits.iter().enumerate() {
            if *bit {
                flags[i / 8] |= 1 << (i % 8);
            }
        }
        flags
    }

    /// The node's `CalcHash`
    fn node_calc_hash(n: u32, height: u32, pos: u64, txids: &[Hash256]) -> Hash256 {
        if height == 0 {
            return txids[pos as usize];
        }
        let left = node_calc_hash(n, height - 1, pos * 2, txids);
        let right = if pos * 2 + 1 < node_width(n, height - 1) {
            node_calc_hash(n, height - 1, pos * 2 + 1, txids)
        } else {
            left
        };
        hash(&left, &right)
    }

    /// The node's `TraverseAndBuild`
    fn node_build(
        n: u32,
        height: u32,
        pos: u64,
        txids: &[Hash256],
        matched: &[bool],
        bits: &mut Vec<bool>,
        hashes: &mut Vec<Hash256>,
    ) {
        let start = pos << height;
        let end = ((pos + 1) << height).min(u64::from(n));
        let parent_of_match = (start..end).any(|p| matched[p as usize]);
        bits.push(parent_of_match);
        if height == 0 || !parent_of_match {
            hashes.push(node_calc_hash(n, height, pos, txids));
        } else {
            node_build(n, height - 1, pos * 2, txids, matched, bits, hashes);
            if pos * 2 + 1 < node_width(n, height - 1) {
                node_build(n, height - 1, pos * 2 + 1, txids, matched, bits, hashes);
            }
        }
    }

    /// The node's `TraverseAndExtract`; `None` where it sets `fBad`
    #[allow(clippy::too_many_arguments)]
    fn node_extract(
        n: u32,
        height: u32,
        pos: u64,
        bits: &[bool],
        hashes: &[Hash256],
        bits_used: &mut usize,
        hashes_used: &mut usize,
        matches: &mut Vec<Hash256>,
    ) -> Option<Hash256> {
        let parent_of_match = *bits.get(*bits_used)?;
        *bits_used += 1;
        if height == 0 || !parent_of_match {
            let h = *hashes.get(*hashes_used)?;
            *hashes_used += 1;
            if height == 0 && parent_of_match {
                matches.push(h);
            }
            return Some(h);
        }
        let left = node_extract(
            n,
            height - 1,
            pos * 2,
            bits,
            hashes,
            bits_used,
            hashes_used,
            matches,
        )?;
        let right = if pos * 2 + 1 < node_width(n, height - 1) {
            let right = node_extract(
                n,
                height - 1,
                pos * 2 + 1,
                bits,
                hashes,
                bits_used,
                hashes_used,
                matches,
            )?;
            if right == left {
                return None;
            }
            right
        } else {
            left
        };
        Some(hash(&left, &right))
    }

    /// The node's `ExtractMatches`: the merkle root and matched txids, or `None`
    fn node_extract_matches(mb: &MerkleBlock) -> Option<(Hash256, Vec<Hash256>)> {
        let n = mb.total_transactions;
        let bits: Vec<bool> = (0..mb.flags.len() * 8)
            .map(|p| mb.flags[p / 8] & (1 << (p % 8)) != 0)
            .collect();
        if n == 0 || mb.hashes.len() > n as usize || bits.len() < mb.hashes.len() {
            return None;
        }
        let (mut bits_used, mut hashes_used, mut matches) = (0, 0, Vec::new());
        let root = node_extract(
            n,
            node_height(n),
            0,
            &bits,
            &mb.hashes,
            &mut bits_used,
            &mut hashes_used,
            &mut matches,
        )?;
        if bits_used.div_ceil(8) != bits.len().div_ceil(8) || hashes_used != mb.hashes.len() {
            return None;
        }
        Some((root, matches))
    }

    fn txid(i: u32) -> Hash256 {
        let mut h = [0u8; 32];
        h[..4].copy_from_slice(&(i + 1).to_le_bytes());
        Hash256(h)
    }

    /// Small deterministic generator, so the test needs no extra dependency
    fn next_random(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn validate_matches_node_on_built_trees() {
        let mut state = 0x2545_f491_4f6c_dd1d;
        for n in 1..=70u32 {
            let txids: Vec<Hash256> = (0..n).map(txid).collect();
            let root = node_calc_hash(n, node_height(n), 0, &txids);
            let mut patterns: Vec<Vec<bool>> = vec![
                vec![false; n as usize],
                vec![true; n as usize],
                (0..n).map(|i| i == 0).collect(),
                (0..n).map(|i| i == n - 1).collect(),
            ];
            for _ in 0..8 {
                patterns.push(
                    (0..n)
                        .map(|_| next_random(&mut state).is_multiple_of(3))
                        .collect(),
                );
            }
            for matched in patterns {
                let (mut bits, mut hashes) = (Vec::new(), Vec::new());
                node_build(
                    n,
                    node_height(n),
                    0,
                    &txids,
                    &matched,
                    &mut bits,
                    &mut hashes,
                );
                let mb = MerkleBlock {
                    header: header_with_root(root),
                    total_transactions: n,
                    hashes,
                    flags: pack_bits(&bits),
                };
                let expected: Vec<Hash256> =
                    (0..n).filter(|i| matched[*i as usize]).map(txid).collect();
                assert_eq!(node_extract_matches(&mb), Some((root, expected.clone())));
                assert_eq!(mb.validate().unwrap(), expected, "n = {n}");
            }
        }
    }

    #[test]
    fn validate_agrees_with_node_on_arbitrary_input() {
        // Random counts, flags and hashes. Compare the computed root and matches
        // directly, so a tree the node rejects cannot pass here on any root
        let mut state = 0x9e37_79b9_7f4a_7c15;
        let pool: Vec<Hash256> = (0..4).map(txid).collect();
        let mut accepted = 0;
        for _ in 0..200_000 {
            let n = (next_random(&mut state) % 13) as u32;
            let hashes = (0..next_random(&mut state) % 10)
                .map(|_| pool[(next_random(&mut state) % 4) as usize])
                .collect();
            let flags = (0..next_random(&mut state) % 3)
                .map(|_| next_random(&mut state) as u8)
                .collect();
            let mb = MerkleBlock {
                header: header_with_root(Hash256([0xee; 32])),
                total_transactions: n,
                hashes,
                flags,
            };
            let node = node_extract_matches(&mb);
            accepted += usize::from(node.is_some());
            assert_eq!(mb.extract_matches().ok(), node, "{mb:?}");
        }
        // The generator must reach both outcomes for the comparison to mean anything
        assert!(accepted > 1000, "only {accepted} accepted");
    }

    #[test]
    fn validate_agrees_with_node_on_damaged_trees() {
        // Valid trees of up to 130 transactions, each damaged in up to three
        // random ways, so that deep trees are compared near the boundary
        // between accepted and rejected
        let mut state = 0xd1b5_4a32_d192_ed03;
        let (mut accepted, mut rejected) = (0, 0);
        for _ in 0..4_000 {
            let n = (next_random(&mut state) % 130 + 1) as u32;
            let txids: Vec<Hash256> = (0..n).map(txid).collect();
            let matched: Vec<bool> = (0..n)
                .map(|_| next_random(&mut state).is_multiple_of(4))
                .collect();
            let (mut bits, mut hashes) = (Vec::new(), Vec::new());
            node_build(
                n,
                node_height(n),
                0,
                &txids,
                &matched,
                &mut bits,
                &mut hashes,
            );
            let mut flags = pack_bits(&bits);
            for _ in 0..next_random(&mut state) % 4 {
                let r = next_random(&mut state);
                match r % 6 {
                    0 if !flags.is_empty() => {
                        let i = (r >> 8) as usize % (flags.len() * 8);
                        flags[i / 8] ^= 1 << (i % 8);
                    }
                    1 if !hashes.is_empty() => {
                        hashes.remove((r >> 8) as usize % hashes.len());
                    }
                    2 if !hashes.is_empty() => {
                        let i = (r >> 8) as usize % hashes.len();
                        hashes.insert(i, hashes[i]);
                    }
                    3 if hashes.len() > 1 => {
                        let i = (r >> 8) as usize % (hashes.len() - 1);
                        hashes.swap(i, i + 1);
                    }
                    4 => flags.push((r >> 8) as u8),
                    _ => {
                        flags.pop();
                    }
                }
            }
            let mb = MerkleBlock {
                header: header_with_root(Hash256([0xee; 32])),
                total_transactions: n,
                hashes,
                flags,
            };
            let node = node_extract_matches(&mb);
            if node.is_some() {
                accepted += 1;
            } else {
                rejected += 1;
            }
            assert_eq!(mb.extract_matches().ok(), node, "{mb:?}");
        }
        assert!(
            accepted > 800 && rejected > 800,
            "{accepted} accepted, {rejected} rejected"
        );
    }

    fn hash(a: &Hash256, b: &Hash256) -> Hash256 {
        let mut v = Vec::with_capacity(64);
        v.write_all(&a.0).unwrap();
        v.write_all(&b.0).unwrap();
        sha256d(&v)
    }
}
