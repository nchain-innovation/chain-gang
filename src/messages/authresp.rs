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
/// 70- to 72-byte signature, each with a varint length.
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
    /// Checks the field lengths are those the node accepts
    pub fn validate(&self) -> Result<(), ChainGangError> {
        if self.public_key.len() != AUTHRESP_PUBLIC_KEY_LENGTH {
            return Err(ChainGangError::BadData(format!(
                "authresp public key of {} bytes",
                self.public_key.len()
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
        Ok(Authresp {
            public_key,
            client_nonce,
            signature,
        })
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
}
