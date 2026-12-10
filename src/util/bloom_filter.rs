use crate::util::{read_exact_vec, var_int, ChainGangError, Serializable};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use hex;
use murmur3::murmur3_32_of_slice;
use rand::random;
use std::fmt;
use std::io;
use std::io::{Read, Write};
use std::num::Wrapping;

/// Maximum number of bytes in the bloom filter bit field
pub const BLOOM_FILTER_MAX_FILTER_SIZE: usize = 36000;

/// Maximum number of hash functions for the bloom filter
pub const BLOOM_FILTER_MAX_HASH_FUNCS: usize = 50;

/// Bloom filter used by SPV nodes to limit transactions received
#[derive(Default, PartialEq, Eq, Hash, Clone)]
pub struct BloomFilter {
    /// Filter bit field
    pub filter: Vec<u8>,
    /// Number of hash functions used
    pub num_hash_funcs: usize,
    /// Random tweak to generate the hash functions
    pub tweak: u32,
}

impl BloomFilter {
    /// Creates a new bloom filter
    ///
    /// * `insert` - Number of items expected to be inserted into the bloom filter
    /// * `pr_false_pos` - Desired probability of a false positive, greater
    ///   than 0 and less than 1
    pub fn new(insert: f64, pr_false_pos: f64) -> Result<BloomFilter, ChainGangError> {
        if !insert.is_normal() || insert < 0. {
            return Err(ChainGangError::BadArgument("insert not valid".to_string()));
        }
        // At 1 or more the computed size is zero or negative, which would
        // silently give an empty filter that matches everything.
        if !pr_false_pos.is_normal() || pr_false_pos < 0. || pr_false_pos >= 1. {
            return Err(ChainGangError::BadArgument(
                "pr_false_pos not valid".to_string(),
            ));
        }
        let ln2 = 2_f64.ln();
        let size = (-1_f64 / ln2.powf(2_f64) * insert * pr_false_pos.ln()) / 8_f64;
        let size = size.min(BLOOM_FILTER_MAX_FILTER_SIZE as f64);
        let num_hash_funcs = (size) * 8_f64 / insert * ln2;
        let num_hash_funcs = num_hash_funcs.min(BLOOM_FILTER_MAX_HASH_FUNCS as f64);
        let size = size.ceil() as usize;
        let num_hash_funcs = num_hash_funcs.ceil() as usize;
        let tweak = random();
        debug!(
            "Creating bloom filter of size: {size}, n_hash funcs: {num_hash_funcs}, tweak: {tweak}"
        );
        Ok(BloomFilter {
            filter: vec![0; size],
            num_hash_funcs,
            tweak,
        })
    }

    /// Adds data to the bloom filter
    ///
    /// Does nothing if the filter has no bits, as in Bitcoin Core, which
    /// guards this case against a divide by zero (CVE-2013-5700).
    pub fn add(&mut self, data: &[u8]) {
        debug!("Adding to bloom filter: {:?}", hex::encode(data));
        if self.filter.is_empty() {
            return;
        }
        for i in 0..self.hash_funcs_used() {
            let c = self.bit_index(i, data);
            self.filter[c / 8] |= 1 << (c % 8);
        }
    }

    /// Probabilistically returns whether the bloom filter contains the given data
    ///
    /// There may be false positives, but there won't be false negatives.
    /// A filter with no bits matches everything, as in Bitcoin Core.
    pub fn contains(&self, data: &[u8]) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        for i in 0..self.hash_funcs_used() {
            let c = self.bit_index(i, data);
            if self.filter[c / 8] & (1 << (c % 8)) == 0 {
                return false;
            }
        }
        true
    }

    /// How many hash functions `add` and `contains` run.
    ///
    /// A filter read without `validate` can declare up to 2^64, and running
    /// them all would never finish. Past the limit the filter is invalid
    /// anyway; using only the first functions still never misses an item
    /// that was added, it only matches more often.
    fn hash_funcs_used(&self) -> usize {
        self.num_hash_funcs.min(BLOOM_FILTER_MAX_HASH_FUNCS)
    }

    /// The bit that hash function `i` sets for `data`, as in BIP 37.
    /// The filter must have at least one byte.
    fn bit_index(&self, i: usize, data: &[u8]) -> usize {
        let seed = Wrapping(i as u32) * Wrapping(0xFBA4C795) + Wrapping(self.tweak);
        let hash = murmur3_32_of_slice(data, seed.0);
        hash as usize % (self.filter.len() * 8)
    }

    /// Returns whether the BloomFilter is valid
    pub fn validate(&self) -> Result<(), ChainGangError> {
        if self.filter.len() > BLOOM_FILTER_MAX_FILTER_SIZE {
            return Err(ChainGangError::BadData("Filter too long".to_string()));
        }
        if self.num_hash_funcs > BLOOM_FILTER_MAX_HASH_FUNCS {
            return Err(ChainGangError::BadData("Too many hash funcs".to_string()));
        }
        Ok(())
    }
}

impl Serializable<BloomFilter> for BloomFilter {
    fn read(reader: &mut dyn Read) -> Result<BloomFilter, ChainGangError> {
        // The declared length is untrusted: grow the buffer only as bytes arrive.
        let filter_len = var_int::read(reader)?;
        let filter = read_exact_vec(reader, filter_len, "bloom filter")?;
        let num_hash_funcs = reader.read_u64::<LittleEndian>()? as usize;
        let tweak = reader.read_u32::<LittleEndian>()?;
        Ok(BloomFilter {
            filter,
            num_hash_funcs,
            tweak,
        })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        var_int::write(self.filter.len() as u64, writer)?;
        writer.write_all(&self.filter)?;
        writer.write_u64::<LittleEndian>(self.num_hash_funcs as u64)?;
        writer.write_u32::<LittleEndian>(self.tweak)?;
        Ok(())
    }
}

impl fmt::Debug for BloomFilter {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("BloomFilter")
            .field("filter", &hex::encode(&self.filter))
            .field("num_hash_funcs", &self.num_hash_funcs)
            .field("tweak", &self.tweak)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn write_read() {
        let mut bf = BloomFilter::new(20000., 0.001).unwrap();
        for i in 0..5 {
            bf.add(&[i; 32]);
        }
        let mut v = Vec::new();
        bf.write(&mut v).unwrap();
        assert!(BloomFilter::read(&mut Cursor::new(&v)).unwrap() == bf);
    }

    #[test]
    fn contains() {
        let mut bf = BloomFilter::new(20000., 0.001).unwrap();
        bf.add(&[5; 32]);
        assert!(bf.contains(&[5; 32]));
        assert!(!bf.contains(&[6; 32]));
    }

    /// Bitcoin Core's `bloom_create_insert_serialize` vector: three items in
    /// a 3-byte filter with 5 hash functions and tweak 0.
    #[test]
    fn bitcoin_core_vector() {
        let mut bf = BloomFilter {
            filter: vec![0; 3],
            num_hash_funcs: 5,
            tweak: 0,
        };
        let item = |s: &str| hex::decode(s).unwrap();
        bf.add(&item("99108ad8ed9bb6274d3980bab5a85c048f0950c8"));
        assert!(bf.contains(&item("99108ad8ed9bb6274d3980bab5a85c048f0950c8")));
        // One bit different
        assert!(!bf.contains(&item("19108ad8ed9bb6274d3980bab5a85c048f0950c8")));
        bf.add(&item("b5a2c786d9ef4658287ced5914b37a1b4aa32eee"));
        bf.add(&item("b9300670b4c5366e95b2699e8b18bc75e5f729c5"));
        assert_eq!(bf.filter, [0x61, 0x4e, 0x9b]);
    }

    /// An empty bit field, which a `filterload` message can carry, used to
    /// divide by zero in `add` and `contains`
    #[test]
    fn empty_filter() {
        let mut v = Vec::new();
        BloomFilter {
            filter: vec![],
            num_hash_funcs: 5,
            tweak: 1,
        }
        .write(&mut v)
        .unwrap();
        let mut bf = BloomFilter::read(&mut Cursor::new(&v)).unwrap();
        bf.add(&[1, 2, 3]);
        assert!(bf.filter.is_empty());
        assert!(bf.contains(&[1, 2, 3]));
        assert!(bf.contains(&[4, 5, 6]));
    }

    /// A declared length far beyond the data used to be allocated up front
    #[test]
    fn read_huge_declared_length() {
        // var_int 0xff: an 8-byte length of 2^62, followed by 3 bytes
        let mut b = vec![0xff];
        b.extend_from_slice(&(1u64 << 62).to_le_bytes());
        b.extend_from_slice(&[1, 2, 3]);
        assert!(BloomFilter::read(&mut Cursor::new(&b)).is_err());
    }

    #[test]
    fn invalid() {
        assert!(BloomFilter::new(0., 0.5).is_err());
        assert!(BloomFilter::new(1., 0.).is_err());
        assert!(BloomFilter::new(-1., 0.5).is_err());
        assert!(BloomFilter::new(1., -1.).is_err());
        assert!(BloomFilter::new(1., f64::NAN).is_err());
        assert!(BloomFilter::new(f64::NAN, 0.5).is_err());
        // A rate of 1 or more used to give an empty, match-everything filter
        assert!(BloomFilter::new(1., 1.).is_err());
        assert!(BloomFilter::new(10., 2.).is_err());
        assert!(BloomFilter::new(10., f64::INFINITY).is_err());
        assert!(BloomFilter::new(10., 0.999).is_ok());
    }

    /// An unvalidated filter declaring 2^64 - 1 hash functions used to loop
    /// for practically ever
    #[test]
    fn huge_hash_func_count() {
        let mut v = Vec::new();
        BloomFilter {
            filter: vec![0; 8],
            num_hash_funcs: usize::MAX,
            tweak: 7,
        }
        .write(&mut v)
        .unwrap();
        let mut bf = BloomFilter::read(&mut Cursor::new(&v)).unwrap();
        assert!(bf.validate().is_err());
        bf.add(&[1, 2, 3]);
        assert!(bf.contains(&[1, 2, 3]));

        // Capped, it sets exactly the bits of a filter with the maximum count
        let mut capped = BloomFilter {
            filter: vec![0; 8],
            num_hash_funcs: BLOOM_FILTER_MAX_HASH_FUNCS,
            tweak: 7,
        };
        capped.add(&[1, 2, 3]);
        assert_eq!(bf.filter, capped.filter);
    }

    #[test]
    fn validate() {
        let bf = BloomFilter {
            filter: vec![0, 1, 2, 3, 4, 5],
            num_hash_funcs: 30,
            tweak: 100,
        };
        assert!(bf.validate().is_ok());

        let mut bf_clone = bf.clone();
        bf_clone.filter = vec![0; BLOOM_FILTER_MAX_FILTER_SIZE + 1];
        assert!(bf_clone.validate().is_err());

        let mut bf_clone = bf.clone();
        bf_clone.num_hash_funcs = BLOOM_FILTER_MAX_HASH_FUNCS + 1;
        assert!(bf_clone.validate().is_err());
    }
}
