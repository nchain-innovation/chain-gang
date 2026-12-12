use crate::messages::message::Payload;

use crate::util::{read_exact_vec, var_int, ChainGangError, Serializable};
use byteorder::{ReadBytesExt, WriteBytesExt};
use std::io;
use std::io::{Read, Write};

// [createstrm message format] <https://github.com/bitcoin-sv-specs/protocol/blob/master/p2p/multistreams.md>

/// Minimum supported stream type value: GENERAL
pub const MIN_SUPPORTED_STREAM_TYPE: u8 = 1;
/// Maximum supported stream type value: DATA4
///
/// The node's `StreamType` runs GENERAL = 1, DATA1 = 2, DATA2 = 3,
/// DATA3 = 4 and DATA4 = 5 (`net/stream.h`, v1.2.3). This was 4, which
/// refused DATA4 (#282).
pub const MAX_SUPPORTED_STREAM_TYPE: u8 = 5;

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
        // check there is an association_id
        if self.association_id.is_empty() {
            let msg = "Association ID is empty".to_string();
            return Err(ChainGangError::BadData(msg));
        }
        Ok(())
    }
}

impl Serializable<Createstrm> for Createstrm {
    fn read(reader: &mut dyn Read) -> Result<Createstrm, ChainGangError> {
        let mut ret = Createstrm {
            ..Default::default()
        };
        // Read association_id
        if let Ok(ass_len) = reader.read_u8() {
            if ass_len > 0 {
                ret.association_id = vec![0; ass_len.into()];
                reader.read_exact(&mut ret.association_id)?;
            }
        }
        // Read stream_type
        ret.stream_type = reader.read_u8()?;
        // Read stream_policy
        if let Ok(stream_policy_size) = var_int::read(reader) {
            let stream_policy_bytes =
                read_exact_vec(reader, stream_policy_size, "createstream stream policy")?;
            ret.stream_policy = String::from_utf8(stream_policy_bytes)?;
        }
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        // Write association_id
        writer.write_u8(self.association_id.len().try_into().unwrap())?;
        writer.write_all(&self.association_id)?;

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
        // association_id
        1 + self.association_id.len() +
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
            association_id: vec![1, 2, 3, 4],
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
            association_id: vec![0; 17],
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
}
