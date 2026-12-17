use crate::messages::message::Payload;

use crate::util::{read_exact_vec, var_int, ChainGangError, Serializable};
use byteorder::{ReadBytesExt, WriteBytesExt};
use std::io;
use std::io::{Read, Write};

// [createstrm message format] <https://github.com/bitcoin-sv-specs/protocol/blob/master/p2p/multistreams.md>

/// Minimum supported stream type value: GENERAL
///
/// A deliberate difference from the node, which also accepts UNKNOWN = 0:
/// its parser checks only the upper bound, and `Association::MoveStream`
/// takes any type the association does not have yet. UNKNOWN is the node's
/// placeholder value rather than a stream a peer would ask for, so chain-gang
/// refuses it.
pub const MIN_SUPPORTED_STREAM_TYPE: u8 = 1;
/// Maximum supported stream type value: DATA4
///
/// The node's `StreamType` runs GENERAL = 1, DATA1 = 2, DATA2 = 3,
/// DATA3 = 4 and DATA4 = 5 (`net/stream.h`, v1.2.3). This was 4, which
/// refused DATA4 (#282).
pub const MAX_SUPPORTED_STREAM_TYPE: u8 = 5;

/// Association ID type byte for a UUID, the only type the node supports
/// (`AssociationID::IDType::UUID`).
pub const ASSOCIATION_ID_TYPE_UUID: u8 = 0;

/// Length of a UUID association ID: the type byte, then 16 bytes.
pub const UUID_ASSOCIATION_ID_LENGTH: usize = 17;

/// Checks an association ID as the node's `AssociationID::Make` does: more
/// than 1 byte, the UUID type byte, then exactly 16 bytes.
pub(crate) fn validate_association_id(id: &[u8]) -> Result<(), ChainGangError> {
    let msg = if id.len() <= 1 {
        "Association ID is empty".to_string()
    } else if id[0] != ASSOCIATION_ID_TYPE_UUID {
        format!("Unsupported association ID type {}", id[0])
    } else if id.len() != UUID_ASSOCIATION_ID_LENGTH {
        format!("Wrong number of bytes in UUID ({} != 16)", id.len() - 1)
    } else {
        return Ok(());
    };
    Err(ChainGangError::BadData(msg))
}

/// Reads an association ID with its CompactSize length, as the node does.
pub(crate) fn read_association_id(reader: &mut dyn Read) -> Result<Vec<u8>, ChainGangError> {
    let len = var_int::read(reader)?;
    read_exact_vec(reader, len, "association ID")
}

/// Writes an association ID with its CompactSize length, as the node reads
/// it. That is a single byte below 253; this used to write a single byte
/// always, wrong from 253 and a panic past 255.
pub(crate) fn write_association_id(id: &[u8], writer: &mut dyn Write) -> io::Result<()> {
    var_int::write(id.len() as u64, writer)?;
    writer.write_all(id)
}

/// Serialized size of an association ID and its length.
pub(crate) fn association_id_size(id: &[u8]) -> usize {
    var_int::size(id.len() as u64) + id.len()
}

/// Createstrm payload
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct Createstrm {
    /// ID to use to identify this new association
    pub association_id: Vec<u8>,
    /// Enumeration to identify the type of this new stream (1 - 5)
    pub stream_type: u8,
    /// Name of the stream policy to use on this association, empty for the
    /// default. It is always written, as the node always reads it.
    pub stream_policy: String,
}

impl Createstrm {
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

impl Serializable<Createstrm> for Createstrm {
    fn read(reader: &mut dyn Read) -> Result<Createstrm, ChainGangError> {
        let mut ret = Createstrm {
            ..Default::default()
        };
        ret.association_id = read_association_id(reader)?;
        // Read stream_type
        ret.stream_type = reader.read_u8()?;
        // Read stream_policy
        if let Some(stream_policy_size) = var_int::read_optional(reader)? {
            let stream_policy_bytes =
                read_exact_vec(reader, stream_policy_size, "createstream stream policy")?;
            ret.stream_policy = String::from_utf8(stream_policy_bytes)?;
        }
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        write_association_id(&self.association_id, writer)?;

        // Write stream_type
        writer.write_u8(self.stream_type)?;

        // Write stream_policy, even when empty: the node always reads it, and
        // rejects a message without it as badly formatted (#282).
        var_int::write(self.stream_policy.len() as u64, writer)?;
        writer.write_all(self.stream_policy.as_bytes())?;
        Ok(())
    }
}

impl Payload<Createstrm> for Createstrm {
    fn size(&self) -> usize {
        association_id_size(&self.association_id) +
        // stream type
        1 +
        // stream_policy
        var_int::size(self.stream_policy.len() as u64) +
        self.stream_policy.len()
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
        let m = Createstrm {
            association_id: vec![1, 2, 3, 4],
            stream_type: MIN_SUPPORTED_STREAM_TYPE,
            stream_policy: "policy".to_string(),
        };

        m.write(&mut v).unwrap();
        assert!(v.len() == m.size());
        assert!(Createstrm::read(&mut Cursor::new(&v)).unwrap() == m);
    }

    #[test]
    fn validate() {
        let m = Createstrm {
            association_id: uuid_id(),
            stream_type: MIN_SUPPORTED_STREAM_TYPE,
            stream_policy: "policy".to_string(),
        };

        // Valid
        assert!(m.validate().is_ok());
        // Unsupported stream_type
        let m2 = Createstrm {
            stream_type: 0,
            ..m.clone()
        };
        assert!(m2.validate().is_err());
        // Bad association_id - should be ignored
        let m3 = Createstrm {
            association_id: vec![],
            ..m.clone()
        };
        assert!(m3.validate().is_err());
    }

    /// The node's stream types run GENERAL = 1 to DATA4 = 5, and it accepts
    /// any below its `MAX_STREAM_TYPE`, 6 (`net/stream.h`, v1.2.3).
    /// chain-gang stopped at 4, so it refused a DATA4 stream (#282).
    #[test]
    fn data4_is_a_supported_stream_type() {
        let m = Createstrm {
            association_id: uuid_id(),
            stream_type: 5,
            stream_policy: String::new(),
        };
        assert!(m.validate().is_ok());
        let m = Createstrm {
            stream_type: 6,
            ..m
        };
        assert!(m.validate().is_err());
    }

    /// The node always reads the policy name, so an empty one is still
    /// written, as a zero length. chain-gang left it out, and the node
    /// rejected the message as badly formatted (#282).
    #[test]
    fn empty_policy_is_written_as_a_zero_length() {
        let m = Createstrm {
            association_id: vec![0, 1, 2],
            stream_type: 2,
            stream_policy: String::new(),
        };
        let mut v = Vec::new();
        m.write(&mut v).unwrap();
        assert_eq!(v, [3, 0, 1, 2, 2, 0]);
        assert_eq!(v.len(), m.size());
        assert_eq!(Createstrm::read(&mut Cursor::new(&v)).unwrap(), m);
    }
    /// A non-canonical policy length is an error, not a missing policy (#316).
    #[test]
    fn a_non_canonical_policy_length_is_an_error() {
        let mut v = vec![3, 0, 1, 2, 2];
        assert_eq!(
            Createstrm::read(&mut Cursor::new(&v))
                .unwrap()
                .stream_policy,
            ""
        );
        v.extend([0xfd, 0, 0]);
        assert!(Createstrm::read(&mut Cursor::new(&v)).is_err());
    }

    fn valid() -> Createstrm {
        Createstrm {
            association_id: uuid_id(),
            stream_type: MIN_SUPPORTED_STREAM_TYPE,
            stream_policy: "policy".to_string(),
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
        let with_id = |association_id: Vec<u8>| Createstrm {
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
            let m = Createstrm {
                association_id: vec![9; len],
                ..valid()
            };
            let mut v = Vec::new();
            m.write(&mut v).unwrap();
            assert_eq!(v[..prefix.len()], prefix[..], "{len}");
            assert_eq!(v.len(), m.size(), "{len}");
            assert_eq!(Createstrm::read(&mut Cursor::new(&v)).unwrap(), m, "{len}");
        }
    }
}
