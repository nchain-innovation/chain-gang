use std::io;
use std::io::{Read, Write};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use k256::ecdsa::VerifyingKey;

use crate::messages::message::Payload;
use crate::util::{read_exact_vec, var_int, ChainGangError, Serializable};

/// The only revokemid message version
pub const REVOKEMID_VERSION: u32 = 0;

/// The length of each compressed public key in a revokemid
pub const REVOKEMID_KEY_LENGTH: usize = 33;

/// The longest signature field a revokemid can have: two signatures of up
/// to 255 bytes, each with a length byte
const MAX_SIGNATURE_FIELD_LENGTH: u64 = 2 * (1 + 255);

/// The revokemid message: an early notice that a miner ID is revoked
///
/// Read as the node's `RevokeMid`: version 0, the revocation key, the miner
/// ID and the revocation message (the miner ID to revoke), each a valid
/// 33-byte compressed public key, then a varint-length field holding the
/// two signatures, each with a one-byte length. The signatures are not
/// verified here.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Revokemid {
    /// The message version: [`REVOKEMID_VERSION`]
    pub version: u32,
    /// The miner's revocation key
    pub revocation_key: [u8; REVOKEMID_KEY_LENGTH],
    /// The miner's current miner ID
    pub miner_id: [u8; REVOKEMID_KEY_LENGTH],
    /// The miner ID to revoke
    pub revocation_message: [u8; REVOKEMID_KEY_LENGTH],
    /// The revocation key's signature of the revocation message
    pub sig1: Vec<u8>,
    /// The miner ID's signature of the revocation message
    pub sig2: Vec<u8>,
}

impl Revokemid {
    /// Checks the version and keys as the node does when reading, and that
    /// each signature fits its one-byte length
    pub fn validate(&self) -> Result<(), ChainGangError> {
        if self.version != REVOKEMID_VERSION {
            return Err(ChainGangError::BadData(format!(
                "Unsupported revokemid version {}",
                self.version
            )));
        }
        for (name, key) in [
            ("revocation key", &self.revocation_key),
            ("miner ID", &self.miner_id),
            ("revocation message", &self.revocation_message),
        ] {
            // A compressed key: k256 would also take SEC1's 0x05 "compact"
            // form, which the node's CPubKey does not
            if !matches!(key[0], 0x02 | 0x03) || VerifyingKey::from_sec1_bytes(key).is_err() {
                return Err(ChainGangError::BadData(format!("Invalid revokemid {name}")));
            }
        }
        if self.sig1.len() > 255 || self.sig2.len() > 255 {
            return Err(ChainGangError::BadData(
                "revokemid signature over 255 bytes".to_string(),
            ));
        }
        Ok(())
    }

    fn signature_field_len(&self) -> usize {
        2 + self.sig1.len() + self.sig2.len()
    }
}

impl Serializable<Revokemid> for Revokemid {
    fn read(reader: &mut dyn Read) -> Result<Revokemid, ChainGangError> {
        let version = reader.read_u32::<LittleEndian>()?;
        if version != REVOKEMID_VERSION {
            return Err(ChainGangError::BadData(format!(
                "Unsupported revokemid version {version}"
            )));
        }
        let mut keys = [[0u8; REVOKEMID_KEY_LENGTH]; 3];
        for key in keys.iter_mut() {
            reader.read_exact(key)?;
        }
        let len = var_int::read(reader)?;
        if len > MAX_SIGNATURE_FIELD_LENGTH {
            return Err(ChainGangError::BadData(format!(
                "revokemid signatures of {len} bytes"
            )));
        }
        let field = read_exact_vec(reader, len, "revokemid signatures")?;
        let bad = || ChainGangError::BadData("Bad size for revokemid signature field".to_string());
        let sig1_len = usize::from(*field.first().ok_or_else(bad)?);
        let sig2_len = usize::from(*field.get(sig1_len + 1).ok_or_else(bad)?);
        if field.len() != sig1_len + sig2_len + 2 {
            return Err(bad());
        }
        let [revocation_key, miner_id, revocation_message] = keys;
        let ret = Revokemid {
            version,
            revocation_key,
            miner_id,
            revocation_message,
            sig1: field[1..1 + sig1_len].to_vec(),
            sig2: field[2 + sig1_len..].to_vec(),
        };
        ret.validate()?;
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        let too_long = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "revokemid signature over 255 bytes",
            )
        };
        let sig1_len = u8::try_from(self.sig1.len()).map_err(|_| too_long())?;
        let sig2_len = u8::try_from(self.sig2.len()).map_err(|_| too_long())?;
        writer.write_u32::<LittleEndian>(self.version)?;
        writer.write_all(&self.revocation_key)?;
        writer.write_all(&self.miner_id)?;
        writer.write_all(&self.revocation_message)?;
        var_int::write(self.signature_field_len() as u64, writer)?;
        writer.write_all(&[sig1_len])?;
        writer.write_all(&self.sig1)?;
        writer.write_all(&[sig2_len])?;
        writer.write_all(&self.sig2)
    }
}

impl Payload<Revokemid> for Revokemid {
    fn size(&self) -> usize {
        let field = self.signature_field_len();
        4 + 3 * REVOKEMID_KEY_LENGTH + var_int::size(field as u64) + field
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// The secp256k1 generator, compressed: a valid key
    const G: [u8; 33] = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];

    fn sample() -> Revokemid {
        Revokemid {
            version: 0,
            revocation_key: G,
            miner_id: G,
            revocation_message: G,
            sig1: vec![0x30; 71],
            sig2: vec![0x31; 70],
        }
    }

    fn bytes(r: &Revokemid) -> Vec<u8> {
        let mut v = Vec::new();
        r.write(&mut v).unwrap();
        assert_eq!(v.len(), r.size());
        v
    }

    #[test]
    fn round_trips() {
        let r = sample();
        r.validate().unwrap();
        let v = bytes(&r);
        // version, three keys, then the field's length: 2 + 71 + 70
        assert_eq!(&v[..4], &[0, 0, 0, 0]);
        assert_eq!(v[4 + 99], 143);
        assert_eq!(v[4 + 100], 71);
        assert_eq!(Revokemid::read(&mut Cursor::new(&v)).unwrap(), r);
        // Empty signatures are still two length bytes
        let mut empty = sample();
        empty.sig1.clear();
        empty.sig2.clear();
        assert_eq!(
            Revokemid::read(&mut Cursor::new(bytes(&empty))).unwrap(),
            empty
        );
    }

    #[test]
    fn version_and_keys_are_checked() {
        let mut v = bytes(&sample());
        v[0] = 1;
        assert!(Revokemid::read(&mut Cursor::new(&v)).is_err());
        // Refused on its version alone, before the keys are read
        let err = Revokemid::read(&mut Cursor::new(&[1, 0, 0, 0])).unwrap_err();
        assert!(
            err.to_string().contains("Unsupported revokemid version 1"),
            "{err}"
        );
        // 0x05 is SEC1's compact form, which the node does not accept; 0x04
        // is an uncompressed prefix on a compressed length; and x = 0 is not
        // on the curve (7 has no square root mod p)
        let mut zero_x = [0u8; 33];
        zero_x[0] = 0x02;
        let mut compact = G;
        compact[0] = 0x05;
        let mut uncompressed = G;
        uncompressed[0] = 0x04;
        for bad in [compact, uncompressed, zero_x] {
            for which in 0..3 {
                let mut bad_key = sample();
                let key = match which {
                    0 => &mut bad_key.revocation_key,
                    1 => &mut bad_key.miner_id,
                    _ => &mut bad_key.revocation_message,
                };
                *key = bad;
                assert!(bad_key.validate().is_err(), "{bad:02x?} {which}");
                assert!(Revokemid::read(&mut Cursor::new(bytes(&bad_key))).is_err());
            }
        }
        // The other prefix of a valid x is valid
        let mut odd = sample();
        odd.miner_id[0] = 0x03;
        odd.validate().unwrap();
    }

    #[test]
    fn the_signature_field_must_hold_exactly_two_signatures() {
        let r = sample();
        let start = 4 + 99;
        let good = bytes(&r);
        // One byte more than the signatures declare
        let mut extra = good[..start].to_vec();
        extra.push(144);
        extra.extend(&good[start + 1..]);
        extra.push(0);
        assert!(Revokemid::read(&mut Cursor::new(&extra)).is_err());
        // A first length that runs past the field
        let mut past = good[..start].to_vec();
        past.extend([2, 5, 0]);
        assert!(Revokemid::read(&mut Cursor::new(&past)).is_err());
        // An empty field
        let mut empty = good[..start].to_vec();
        empty.push(0);
        assert!(Revokemid::read(&mut Cursor::new(&empty)).is_err());
        // A declared length longer than two signatures can be
        // is refused before it is read
        let mut long = good[..start].to_vec();
        long.extend([0xfd, 0x01, 0x02]);
        let err = Revokemid::read(&mut Cursor::new(&long)).unwrap_err();
        assert!(
            err.to_string()
                .contains("revokemid signatures of 513 bytes"),
            "{err}"
        );
    }

    #[test]
    fn a_signature_over_255_bytes_cannot_be_written() {
        let mut r = sample();
        r.sig1 = vec![0; 256];
        assert!(r.validate().is_err());
        assert!(r.write(&mut Vec::new()).is_err());
        let mut r = sample();
        r.sig2 = vec![0; 256];
        assert!(r.validate().is_err());
        assert!(r.write(&mut Vec::new()).is_err());
    }

    /// The node's largest field: two 255-byte signatures and their length
    /// bytes, 512 bytes (`revokemid.h`)
    #[test]
    fn two_255_byte_signatures_round_trip() {
        let mut r = sample();
        r.sig1 = vec![0x30; 255];
        r.sig2 = vec![0x31; 255];
        r.validate().unwrap();
        let v = bytes(&r);
        // The field's length, 512, as a compact size
        assert_eq!(&v[4 + 99..4 + 102], &[0xfd, 0x00, 0x02]);
        assert_eq!(v.len(), 4 + 99 + 3 + 512);
        assert_eq!(Revokemid::read(&mut Cursor::new(&v)).unwrap(), r);
        // A 256-byte signature cannot be encoded with its one-byte length;
        // a field one byte longer than the largest is refused
        let mut long = v[..4 + 99].to_vec();
        long.extend([0xfd, 0x01, 0x02]);
        long.extend([0u8; 513]);
        assert!(Revokemid::read(&mut Cursor::new(&long)).is_err());
    }
}
