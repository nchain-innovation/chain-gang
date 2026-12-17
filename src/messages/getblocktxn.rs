use crate::messages::Payload;
use std::io;
use std::io::{Read, Write};

use crate::util::{var_int, ChainGangError, Hash256, Serializable};

/// getblocktxn defined in <https://github.com/bitcoin/bips/blob/master/bip-0152.mediawiki>
/// The getblocktxn message is defined as a message containing a serialized BlockTransactionsRequest message and pchCommand == "getblocktxn".
///
/// getblocktxn payload - BlockTransactionsRequest
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct Getblocktxn {
    /// Hash of the block
    pub blockhash: Hash256,
    /// The transactions requested, as BIP152 encodes them: not their indexes
    /// in the block, but the difference from the previous index, less one
    /// (for the first, its index). So block indexes 1, 2 and 7 are `indexes`
    /// 1, 0 and 4. Use [`Getblocktxn::from_indexes`] and
    /// [`Getblocktxn::block_indexes`] to convert.
    pub indexes: Vec<u64>,
}

impl Getblocktxn {
    /// A request for the transactions at `block_indexes`, which must
    /// increase, encoded as BIP152 encodes them
    pub fn from_indexes(
        blockhash: Hash256,
        block_indexes: &[u64],
    ) -> Result<Getblocktxn, ChainGangError> {
        let mut next = 0u64;
        let mut indexes = Vec::with_capacity(block_indexes.len());
        for &index in block_indexes {
            if index > u64::from(u32::MAX) {
                return Err(ChainGangError::BadArgument(format!(
                    "Block index {index} overflows 32 bits"
                )));
            }
            indexes.push(index.checked_sub(next).ok_or_else(|| {
                ChainGangError::BadArgument(format!(
                    "Block index {index} does not follow the one before it"
                ))
            })?);
            next = index + 1;
        }
        Ok(Getblocktxn { blockhash, indexes })
    }

    /// The indexes in the block of the transactions requested, from the
    /// differential [`Getblocktxn::indexes`], checked as the node's
    /// `BlockTransactionsRequest` checks them: each within 32 bits
    pub fn block_indexes(&self) -> Result<Vec<u64>, ChainGangError> {
        let mut offset = 0u64;
        let mut out = Vec::with_capacity(self.indexes.len());
        for &diff in &self.indexes {
            // offset is at most 2^32, so this cannot overflow once diff is
            // within 32 bits
            if diff > u64::from(u32::MAX) || diff + offset > u64::from(u32::MAX) {
                return Err(ChainGangError::BadData(
                    "getblocktxn indexes overflowed 32 bits".to_string(),
                ));
            }
            let index = diff + offset;
            out.push(index);
            offset = index + 1;
        }
        Ok(out)
    }
}

impl Serializable<Getblocktxn> for Getblocktxn {
    fn read(reader: &mut dyn Read) -> Result<Getblocktxn, ChainGangError> {
        let mut ret = Getblocktxn {
            ..Default::default()
        };
        // Read blockhash
        ret.blockhash = Hash256::read(reader)?;

        // read indexes_length: var_int,
        if let Some(indexes_length) = var_int::read_optional(reader)? {
            for _i in 0..indexes_length {
                let index = var_int::read(reader)?;
                ret.indexes.push(index);
            }
        }
        // The node refuses a request whose indexes overflow 32 bits as it
        // reads it
        ret.block_indexes()?;
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        // Write blockheader
        Hash256::write(&self.blockhash, writer)?;

        // Write shortids_length: var_int
        var_int::write(self.indexes.len() as u64, writer)?;
        for index in &self.indexes {
            var_int::write(*index, writer)?;
        }
        Ok(())
    }
}

impl Payload<Getblocktxn> for Getblocktxn {
    fn size(&self) -> usize {
        32 + // hash256 => 32 bytes
        var_int::size(self.indexes.len() as u64) +
        self.indexes.iter().map(|x| var_int::size(*x)).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::Serializable;
    use std::io::Cursor;

    /// A non-canonical count is an error, not an empty list (#316).
    #[test]
    fn a_non_canonical_count_is_an_error() {
        let mut v = vec![0; 32];
        assert!(Getblocktxn::read(&mut Cursor::new(&v))
            .unwrap()
            .indexes
            .is_empty());
        v.extend([0xfd, 0, 0]);
        assert!(Getblocktxn::read(&mut Cursor::new(&v)).is_err());
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let m = Getblocktxn {
            ..Default::default()
        };

        m.write(&mut v).unwrap();
        assert!(v.len() == m.size());
        assert!(Getblocktxn::read(&mut Cursor::new(&v)).unwrap() == m);
    }
}
