use std::io;
use std::io::{Read, Write};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

use crate::messages::message::Payload;
use crate::util::{read_exact_vec, var_int, ChainGangError, Serializable};

/// The length of the compressed public key an authresp carries
pub const AUTHRESP_PUBLIC_KEY_LENGTH: usize = 33;

/// The shortest DER signature an authresp may carry
pub const AUTHRESP_MIN_SIGNATURE_LENGTH: usize = 0x46;

/// The longest DER signature an authresp may carry
pub const AUTHRESP_MAX_SIGNATURE_LENGTH: usize = 0x48;

/// The authresp message answers an [`Authch`](crate::messages::Authch)
/// challenge: a miner ID public key, the responder's nonce, and its
/// signature of the challenge and nonce
///
/// Read as the node's `ProcessAuthRespMessage`: a 33-byte public key and a
/// 70- to 72-byte signature, each with a varint length. Reading checks
/// these with [`Authresp::validate`].
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct Authresp {
    /// The compressed public key
    pub public_key: Vec<u8>,
    /// The responder's nonce
    pub client_nonce: u64,
    /// The DER signature
    pub signature: Vec<u8>,
}

impl Authresp {
    /// Checks the field lengths are those the node accepts, and that the
    /// public key is a compressed key as the node's `ProcessAuthRespMessage`
    /// checks it (`CPubKey::IsValid`): a 0x02 or 0x03 prefix. Like the node,
    /// this does not check the point is on the curve; the signature check,
    /// which chain-gang does not make, would fail for one that is not.
    pub fn validate(&self) -> Result<(), ChainGangError> {
        if self.public_key.len() != AUTHRESP_PUBLIC_KEY_LENGTH {
            return Err(ChainGangError::BadData(format!(
                "authresp public key of {} bytes",
                self.public_key.len()
            )));
        }
        if !matches!(self.public_key[0], 0x02 | 0x03) {
            return Err(ChainGangError::BadData(format!(
                "authresp public key prefix {:#04x} is not a compressed key's",
                self.public_key[0]
            )));
        }
        if !(AUTHRESP_MIN_SIGNATURE_LENGTH..=AUTHRESP_MAX_SIGNATURE_LENGTH)
            .contains(&self.signature.len())
        {
            return Err(ChainGangError::BadData(format!(
                "authresp signature of {} bytes",
                self.signature.len()
            )));
        }
        Ok(())
    }
}

/// Reads a varint-prefixed byte string of at most `max` bytes, refusing a
/// longer declared length before reading it
fn read_limited(reader: &mut dyn Read, max: usize, field: &str) -> Result<Vec<u8>, ChainGangError> {
    let len = var_int::read(reader)?;
    if len > max as u64 {
        return Err(ChainGangError::BadData(format!(
            "{field} of {len} bytes, over {max}"
        )));
    }
    read_exact_vec(reader, len, field)
}

impl Serializable<Authresp> for Authresp {
    fn read(reader: &mut dyn Read) -> Result<Authresp, ChainGangError> {
        let public_key = read_limited(reader, AUTHRESP_PUBLIC_KEY_LENGTH, "authresp public key")?;
        let client_nonce = reader.read_u64::<LittleEndian>()?;
        let signature = read_limited(reader, AUTHRESP_MAX_SIGNATURE_LENGTH, "authresp signature")?;
        let ret = Authresp {
            public_key,
            client_nonce,
            signature,
        };
        ret.validate()?;
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        var_int::write(self.public_key.len() as u64, writer)?;
        writer.write_all(&self.public_key)?;
        writer.write_u64::<LittleEndian>(self.client_nonce)?;
        var_int::write(self.signature.len() as u64, writer)?;
        writer.write_all(&self.signature)
    }
}

impl Payload<Authresp> for Authresp {
    fn size(&self) -> usize {
        var_int::size(self.public_key.len() as u64)
            + self.public_key.len()
            + 8
            + var_int::size(self.signature.len() as u64)
            + self.signature.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample(sig_len: usize) -> Authresp {
        Authresp {
            public_key: vec![2; 33],
            client_nonce: 0x0102_0304_0506_0708,
            signature: vec![0x30; sig_len],
        }
    }

    #[test]
    fn round_trips() {
        for len in [0x46, 0x47, 0x48] {
            let a = sample(len);
            a.validate().unwrap();
            let mut v = Vec::new();
            a.write(&mut v).unwrap();
            assert_eq!(v.len(), a.size());
            assert_eq!(v[0], 33);
            assert_eq!(&v[34..42], &0x0102_0304_0506_0708u64.to_le_bytes());
            assert_eq!(Authresp::read(&mut Cursor::new(&v)).unwrap(), a);
        }
    }

    #[test]
    fn lengths_are_the_nodes() {
        assert!(sample(0x45).validate().is_err());
        assert!(sample(0x49).validate().is_err());
        let mut short_key = sample(0x47);
        short_key.public_key.pop();
        assert!(short_key.validate().is_err());
        // A 33-byte key needs a compressed key's prefix, as CPubKey::IsValid
        for prefix in [0x00, 0x04, 0x05, 0x06, 0x07] {
            let mut key = sample(0x47);
            key.public_key[0] = prefix;
            let err = key.validate().unwrap_err().to_string();
            assert!(err.contains("not a compressed key"), "{prefix}: {err}");
        }
        let mut odd = sample(0x47);
        odd.public_key[0] = 0x03;
        odd.validate().unwrap();
        // Over-long fields are refused as they are read
        let mut long_key = sample(0x47);
        long_key.public_key.push(0);
        let mut v = Vec::new();
        long_key.write(&mut v).unwrap();
        assert!(Authresp::read(&mut Cursor::new(&v)).is_err());
        let mut v = Vec::new();
        sample(0x49).write(&mut v).unwrap();
        assert!(Authresp::read(&mut Cursor::new(&v)).is_err());
    }

    /// Reading checks what validate checks, so a caller of read alone never
    /// gets an authresp the node would refuse
    #[test]
    fn read_validates() {
        let read = |a: &Authresp| {
            let mut v = Vec::new();
            a.write(&mut v).unwrap();
            Authresp::read(&mut Cursor::new(&v))
        };
        let mut uncompressed = sample(0x47);
        uncompressed.public_key[0] = 0x04;
        let err = read(&uncompressed).unwrap_err().to_string();
        assert!(err.contains("not a compressed key"), "{err}");
        let err = read(&sample(0x45)).unwrap_err().to_string();
        assert!(err.contains("signature of 69 bytes"), "{err}");
        let mut short_key = sample(0x47);
        short_key.public_key.pop();
        let err = read(&short_key).unwrap_err().to_string();
        assert!(err.contains("public key of 32 bytes"), "{err}");
        assert_eq!(read(&sample(0x46)).unwrap(), sample(0x46));
    }
}
