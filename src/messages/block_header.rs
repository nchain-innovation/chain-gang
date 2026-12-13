use crate::network::Network;
use crate::util::{sha256d, ChainGangError, Hash256, Serializable};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::cmp::min;
use std::io;
use std::io::{Read, Write};

/// Block header
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct BlockHeader {
    /// Block version specifying which validation rules to use
    pub version: u32,
    /// Hash of the previous block
    pub prev_hash: Hash256,
    /// Root of the merkle tree of this block's transaction hashes
    pub merkle_root: Hash256,
    /// Timestamp when this block was created as recorded by the miner
    pub timestamp: u32,
    /// Target difficulty bits
    pub bits: u32,
    /// Nonce used to mine the block
    pub nonce: u32,
}

impl BlockHeader {
    /// Size of the BlockHeader in bytes
    pub const SIZE: usize = 80;

    /// Returns the size of the block header in bytes
    pub fn size(&self) -> usize {
        BlockHeader::SIZE
    }

    /// Calculates the hash for this block header
    pub fn hash(&self) -> Hash256 {
        let mut v = Vec::with_capacity(80);
        v.write_u32::<LittleEndian>(self.version).unwrap();
        self.prev_hash.write(&mut v).unwrap();
        self.merkle_root.write(&mut v).unwrap();
        v.write_u32::<LittleEndian>(self.timestamp).unwrap();
        v.write_u32::<LittleEndian>(self.bits).unwrap();
        v.write_u32::<LittleEndian>(self.nonce).unwrap();
        sha256d(&v)
    }

    /// Checks the header as the node's `CheckBlockHeader` and the timestamp
    /// part of `ContextualCheckBlockHeader`
    ///
    /// In the node's order:
    /// - The proof of work: [`BlockHeader::check_proof_of_work`] for
    ///   `network`, on the header's own hash (`high-hash`).
    /// - The timestamp must be later than the median time past: the median
    ///   timestamp of the last 11 of `prev_headers` (fewer if fewer are
    ///   given), which should be in chain order and end with this header's
    ///   parent (`time-too-old`). With no `prev_headers` there is no median
    ///   and the timestamp is not checked, which is right only for a genesis
    ///   header.
    ///
    /// Not checked, because they need more than these arguments: that `bits`
    /// is the target the chain requires (`bad-diffbits`, which needs the
    /// difficulty adjustment rules), that the timestamp is no more than two
    /// hours ahead of network time (`time-too-new`), that the version is at
    /// least 2, 3 or 4 from the BIP34, BIP66 and BIP65 heights
    /// (`bad-version`, which needs the height), that the header is not on a
    /// fork older than the last checkpoint, and that `prev_hash` links to
    /// `prev_headers`.
    pub fn validate(
        &self,
        network: Network,
        prev_headers: &[BlockHeader],
    ) -> Result<(), ChainGangError> {
        self.check_proof_of_work(network)?;
        if let Some(median) = median_time_past(prev_headers) {
            if self.timestamp <= median {
                return Err(ChainGangError::BadData(format!(
                    "Timestamp {} is not after the median time past {median} (time-too-old)",
                    self.timestamp
                )));
            }
        }
        Ok(())
    }

    /// Checks the header's proof of work, as the node's `CheckProofOfWork`
    ///
    /// The compact target in `bits` must decode as the node's `SetCompact`
    /// does to a positive target no easier than the network's
    /// [`Network::pow_limit`], and the header's own hash must not exceed it.
    /// This does not check that `bits` is the target the chain requires at
    /// this height (difficulty adjustment), which needs the previous headers.
    pub fn check_proof_of_work(&self, network: Network) -> Result<(), ChainGangError> {
        let target = compact_target(self.bits).ok_or_else(|| {
            ChainGangError::BadData(format!(
                "Bad compact target {:#010x} (high-hash)",
                self.bits
            ))
        })?;
        if target > network.pow_limit() {
            return Err(ChainGangError::BadData(format!(
                "Target {:#010x} is easier than the network allows (high-hash)",
                self.bits
            )));
        }
        if self.hash() > target {
            return Err(ChainGangError::BadData(
                "Proof of work failed (high-hash)".to_string(),
            ));
        }
        Ok(())
    }
}

/// The median timestamp of the last 11 headers, as the node's
/// `GetMedianTimePast`, or `None` for no headers
pub(crate) fn median_time_past(prev_headers: &[BlockHeader]) -> Option<u32> {
    let last = &prev_headers[prev_headers.len() - min(prev_headers.len(), 11)..];
    let mut timestamps: Vec<u32> = last.iter().map(|h| h.timestamp).collect();
    timestamps.sort_unstable();
    timestamps.get(timestamps.len() / 2).copied()
}

/// Decodes a compact target as the node's `arith_uint256::SetCompact`
///
/// Returns `None` for a target the node's `CheckProofOfWork` rejects as out
/// of range: negative (sign bit set with a non-zero mantissa), zero, or
/// overflowing 256 bits.
fn compact_target(bits: u32) -> Option<Hash256> {
    let size = (bits >> 24) as usize;
    let mut word = bits & 0x007f_ffff;
    if word != 0 && bits & 0x0080_0000 != 0 {
        return None;
    }
    if word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32)) {
        return None;
    }
    let mut target = [0u8; 32];
    if size <= 3 {
        word >>= 8 * (3 - size);
        target[..3].copy_from_slice(&word.to_le_bytes()[..3]);
    } else {
        for (i, byte) in word.to_le_bytes()[..3].iter().enumerate() {
            // The overflow check above leaves only zero bytes past the end.
            if let Some(t) = target.get_mut(size - 3 + i) {
                *t = *byte;
            }
        }
    }
    if target == [0u8; 32] {
        return None;
    }
    Some(Hash256(target))
}

impl Serializable<BlockHeader> for BlockHeader {
    fn read(reader: &mut dyn Read) -> Result<BlockHeader, ChainGangError> {
        let version = reader.read_u32::<LittleEndian>()?;
        let prev_hash = Hash256::read(reader)?;
        let merkle_root = Hash256::read(reader)?;
        let ts = reader.read_u32::<LittleEndian>()?;
        let bits = reader.read_u32::<LittleEndian>()?;
        let nonce = reader.read_u32::<LittleEndian>()?;
        Ok(BlockHeader {
            version,
            prev_hash,
            merkle_root,
            timestamp: ts,
            bits,
            nonce,
        })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        writer.write_u32::<LittleEndian>(self.version)?;
        self.prev_hash.write(writer)?;
        self.merkle_root.write(writer)?;
        writer.write_u32::<LittleEndian>(self.timestamp)?;
        writer.write_u32::<LittleEndian>(self.bits)?;
        writer.write_u32::<LittleEndian>(self.nonce)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn compact_target_decodes_as_the_node() {
        let t = |bits| compact_target(bits).map(|h| h.encode());
        assert_eq!(
            t(0x1d00ffff).unwrap(),
            "00000000ffff0000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(
            t(0x207fffff).unwrap(),
            "7fffff0000000000000000000000000000000000000000000000000000000000"
        );
        // Sizes of 3 or less shift the mantissa right.
        assert_eq!(t(0x03123456).unwrap(), format!("{:064x}", 0x123456));
        assert_eq!(t(0x02123456).unwrap(), format!("{:064x}", 0x1234));
        assert_eq!(t(0x01123456).unwrap(), format!("{:064x}", 0x12));
        // At size 33 a two-byte mantissa still fits in 256 bits; three bytes
        // do not.
        assert!(t(0x2100ffff).is_some());
        assert!(t(0x2101ffff).is_none());
        // At size 34 only a one-byte mantissa fits.
        assert!(t(0x220000ff).is_some());
        assert!(t(0x220001ff).is_none());
        // Negative, zero and overflowing targets are refused.
        for bits in [
            0x1d80ffff_u32,
            0,
            0x1d000000,
            0x01003456,
            0x23000001,
            0x22000100,
        ] {
            assert!(t(bits).is_none(), "{bits:#010x}");
        }
    }

    #[test]
    fn genesis_headers_meet_their_network_limits() {
        use crate::network::Network::*;
        for net in [BSV_Mainnet, BSV_Testnet, BSV_STN, BSV_Regtest] {
            net.genesis_block()
                .header
                .check_proof_of_work(net)
                .unwrap_or_else(|e| panic!("{net:?}: {e}"));
        }
        // Regtest's target is far easier than mainnet allows.
        assert!(BSV_Regtest
            .genesis_block()
            .header
            .check_proof_of_work(BSV_Mainnet)
            .is_err());
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let block_header = BlockHeader {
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
        };
        block_header.write(&mut v).unwrap();
        assert!(v.len() == block_header.size());
        assert!(BlockHeader::read(&mut Cursor::new(&v)).unwrap() == block_header);
    }

    #[test]
    fn hash() {
        let block_header = BlockHeader {
            version: 0x00000001,
            prev_hash: Hash256::decode(
                "00000000000008a3a41b85b8b29ad444def299fee21793cd8b9e567eab02cd81",
            )
            .unwrap(),
            merkle_root: Hash256::decode(
                "2b12fcf1b09288fcaff797d71e950e71ae42b91e8bdb2304758dfcffc2b620e3",
            )
            .unwrap(),
            timestamp: 0x4dd7f5c7,
            bits: 0x1a44b9f2,
            nonce: 0x9546a142,
        };
        let str_hash = block_header.hash().encode();
        let expected_hash = "00000000000000001e8d6829a8a21adc5d38d0a473b144b6765798e61f98bd1d";
        assert!(str_hash == expected_hash);
    }

    #[test]
    fn validate() {
        let prev_hash =
            Hash256::decode("00000000000008a3a41b85b8b29ad444def299fee21793cd8b9e567eab02cd81")
                .unwrap();

        let mut headers = Vec::new();
        for i in 0..11 {
            headers.push(BlockHeader {
                timestamp: i * 10,
                ..Default::default()
            });
        }

        let valid = BlockHeader {
            version: 0x00000001,
            prev_hash,
            merkle_root: Hash256::decode(
                "2b12fcf1b09288fcaff797d71e950e71ae42b91e8bdb2304758dfcffc2b620e3",
            )
            .unwrap(),
            timestamp: 0x4dd7f5c7,
            bits: 0x1a44b9f2,
            nonce: 0x9546a142,
        };
        assert!(valid.validate(Network::BSV_Mainnet, &headers).is_ok());

        // Bad timestamp
        let h = valid.clone();
        for header in headers.iter_mut() {
            header.timestamp = valid.timestamp + 1;
        }
        assert!(h.validate(Network::BSV_Mainnet, &headers).is_err());

        // Bad POW
        let mut h = valid.clone();
        h.nonce = 0;
        assert!(h.validate(Network::BSV_Mainnet, &[]).is_err());
    }
}
