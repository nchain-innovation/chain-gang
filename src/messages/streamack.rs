use crate::messages::message::Payload;

use crate::messages::createstrm::{
    association_id_size, read_association_id, validate_association_id, write_association_id,
};
use crate::messages::{MAX_SUPPORTED_STREAM_TYPE, MIN_SUPPORTED_STREAM_TYPE};
use crate::util::{ChainGangError, Serializable};
use byteorder::{ReadBytesExt, WriteBytesExt};
use std::io;
use std::io::{Read, Write};
/// [streamack message format] <https://github.com/bitcoin-sv-specs/protocol/blob/master/p2p/multistreams.md>
///
/// Streamack payload
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct Streamack {
    /// ID to use to identify this new association
    pub association_id: Vec<u8>,
    /// Enumeration to identify the type of this new stream (1 - 5)
    pub stream_type: u8,
}

impl Streamack {
    /// Checks if the message is valid
    pub fn validate(&self) -> Result<(), ChainGangError> {
        // check stream_type is in range
        if self.stream_type < MIN_SUPPORTED_STREAM_TYPE
            || self.stream_type > MAX_SUPPORTED_STREAM_TYPE
        {
            let msg = format!("Unsupported stream type: {}", self.stream_type);
            return Err(ChainGangError::BadData(msg));
        }
        validate_association_id(&self.association_id)
    }
}

impl Serializable<Streamack> for Streamack {
    fn read(reader: &mut dyn Read) -> Result<Streamack, ChainGangError> {
        let mut ret = Streamack {
            ..Default::default()
        };
        ret.association_id = read_association_id(reader)?;
        // Read stream_type
        ret.stream_type = reader.read_u8()?;
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        write_association_id(&self.association_id, writer)?;

        // Write stream_type
        writer.write_u8(self.stream_type)?;
        Ok(())
    }
}

impl Payload<Streamack> for Streamack {
    fn size(&self) -> usize {
        association_id_size(&self.association_id) +
        // stream type
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::Serializable;
    use std::io::Cursor;

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let m = Streamack {
            association_id: vec![1, 2, 3, 4],
            stream_type: MIN_SUPPORTED_STREAM_TYPE,
        };

        m.write(&mut v).unwrap();
        assert!(v.len() == m.size());
        assert!(Streamack::read(&mut Cursor::new(&v)).unwrap() == m);
    }

    #[test]
    fn validate() {
        let m = Streamack {
            association_id: uuid_id(),
            stream_type: MIN_SUPPORTED_STREAM_TYPE,
        };

        // Valid
        assert!(m.validate().is_ok());
        // Unsupported stream_type
        let m2 = Streamack {
            stream_type: 0,
            ..m.clone()
        };
        assert!(m2.validate().is_err());
        // Bad association_id - should be ignored
        let m3 = Streamack {
            association_id: vec![],
            ..m.clone()
        };
        assert!(m3.validate().is_err());
    }

    /// DATA4, stream type 5, is a stream type the node accepts (#282).
    #[test]
    fn data4_is_a_supported_stream_type() {
        let m = Streamack {
            association_id: uuid_id(),
            stream_type: 5,
        };
        assert!(m.validate().is_ok());
        let m = Streamack {
            stream_type: 6,
            ..m
        };
        assert!(m.validate().is_err());
    }
    fn valid() -> Streamack {
        Streamack {
            association_id: uuid_id(),
            stream_type: MIN_SUPPORTED_STREAM_TYPE,
        }
    }

    /// A UUID association ID as the node builds one: type byte 0, then 16
    /// bytes.
    fn uuid_id() -> Vec<u8> {
        let mut id = vec![0];
        id.extend(1..=16);
        id
    }

    /// The node accepts only a UUID association ID: more than 1 byte, a type
    /// byte of 0, then exactly 16 bytes (`AssociationID::Make`, v1.2.3).
    /// chain-gang only checked that the ID was not empty.
    #[test]
    fn association_id_is_validated_as_the_node_does() {
        let with_id = |association_id: Vec<u8>| Streamack {
            association_id,
            ..valid()
        };
        assert!(with_id(uuid_id()).validate().is_ok());
        let mut other_type = uuid_id();
        other_type[0] = 1;
        for id in [
            vec![],
            vec![0],
            other_type,
            uuid_id()[..16].to_vec(),
            [uuid_id(), vec![0]].concat(),
        ] {
            assert!(with_id(id.clone()).validate().is_err(), "{id:02x?}");
        }
    }

    /// The node reads the association ID with a CompactSize length. A single
    /// byte is the same below 253; past that chain-gang wrote a wrong length,
    /// and past 255 `write` panicked.
    #[test]
    fn association_id_length_is_a_compact_size() {
        for (len, prefix) in [
            (252, vec![252]),
            (253, vec![0xfd, 253, 0]),
            (300, vec![0xfd, 0x2c, 0x01]),
        ] {
            let m = Streamack {
                association_id: vec![9; len],
                ..valid()
            };
            let mut v = Vec::new();
            m.write(&mut v).unwrap();
            assert_eq!(v[..prefix.len()], prefix[..], "{len}");
            assert_eq!(v.len(), m.size(), "{len}");
            assert_eq!(Streamack::read(&mut Cursor::new(&v)).unwrap(), m, "{len}");
        }
    }
}
