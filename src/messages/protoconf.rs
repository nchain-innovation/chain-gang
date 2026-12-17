use std::io;
use std::io::{Read, Write};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

use crate::messages::message::Payload;
use crate::util::{read_exact_vec, string_from_raw_bytes, var_int, ChainGangError, Serializable};

/// The number of fields the node's protoconf has: the maximum receive
/// payload length and the stream policies (`CProtoconf::numberOfFields`)
pub const PROTOCONF_NUMBER_OF_FIELDS: u64 = 2;

/// The minimum value for this parameter is 1.048.576. Advertising a lower value is treated as a protocol violation.
pub const MIN_MAX_RECV_PAYLOAD_LENGTH: u32 = 1_048_576;

/// The longest stream policies string a protoconf may carry: ten names of
/// up to 64 bytes and their separators, as the node's
/// `(MAX_STREAM_POLICY_NAME_LENGTH + 1) * MAX_NUM_STREAM_POLICIES`
pub const MAX_STREAM_POLICIES_LENGTH: u64 = (64 + 1) * 10;

/// The stream policy every node supports, and the only one chain-gang uses
pub const DEFAULT_STREAM_POLICY: &str = "Default";

/// Protocol configuration: what the sender is willing to receive
///
/// The payload starts with the number of fields that follow, which the node
/// increments when it adds a field. As the node's `CProtoconf`:
/// - a count of 0 is invalid;
/// - with 1 or more, `max_recv_payload_length` follows;
/// - with 2 or more, `stream_policies` follows;
/// - fields beyond those two are ignored, so a later node's protoconf is
///   still read.
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct Protoconf {
    /// The number of fields that follow (varint). The node sends 2.
    pub number_of_fields: u64,
    /// The value of this parameter specifies the maximum size of P2P message payload (without header)
    /// that the peer sending the protoconf message is willing to accept (receive) from another peer.
    pub max_recv_payload_length: u32,
    /// This parameter is a variable length string containing a comma separated list of stream policy names the sending peer knows about and is happy to use.
    /// Present when `number_of_fields` is 2 or more.
    ///
    /// The node reads it as raw bytes and accepts any, so a string that is
    /// not UTF-8 is read too: each byte that is not part of valid UTF-8
    /// becomes `?`, keeping the length the peer sent.
    pub stream_policies: Option<String>,
}

impl Protoconf {
    /// A protoconf with the node's two fields
    pub fn new(max_recv_payload_length: u32, stream_policies: &str) -> Protoconf {
        Protoconf {
            number_of_fields: PROTOCONF_NUMBER_OF_FIELDS,
            max_recv_payload_length,
            stream_policies: Some(stream_policies.to_string()),
        }
    }

    /// Checks the protoconf message is valid, as the node checks a peer's:
    /// at least one field, and a maximum receive payload length of at least
    /// [`MIN_MAX_RECV_PAYLOAD_LENGTH`]
    pub fn validate(&self) -> Result<(), ChainGangError> {
        if self.number_of_fields == 0 {
            return Err(ChainGangError::BadData(
                "Protoconf has no fields".to_string(),
            ));
        }
        if self.max_recv_payload_length < MIN_MAX_RECV_PAYLOAD_LENGTH {
            let msg = format!(
                "Unsupported max_recv_payload_length: {}",
                self.max_recv_payload_length
            );
            return Err(ChainGangError::BadData(msg));
        }
        if let Some(policies) = &self.stream_policies {
            if policies.len() as u64 > MAX_STREAM_POLICIES_LENGTH {
                return Err(ChainGangError::BadData(format!(
                    "Protoconf stream policies of {} bytes, over {MAX_STREAM_POLICIES_LENGTH}",
                    policies.len()
                )));
            }
        }
        Ok(())
    }

    /// The number of fields written: at most the two known here
    fn fields_written(&self) -> u64 {
        self.number_of_fields.min(PROTOCONF_NUMBER_OF_FIELDS)
    }

    /// The stream policies as written: empty if absent
    fn policies(&self) -> &str {
        self.stream_policies.as_deref().unwrap_or("")
    }
}

impl Serializable<Protoconf> for Protoconf {
    fn read(reader: &mut dyn Read) -> Result<Protoconf, ChainGangError> {
        let number_of_fields = var_int::read(reader)?;
        if number_of_fields == 0 {
            return Err(ChainGangError::BadData(
                "Protoconf has no fields".to_string(),
            ));
        }
        let max_recv_payload_length = reader.read_u32::<LittleEndian>()?;
        let mut stream_policies = None;
        if number_of_fields >= 2 {
            let size = var_int::read(reader)?;
            if size > MAX_STREAM_POLICIES_LENGTH {
                return Err(ChainGangError::BadData(format!(
                    "Protoconf stream policies of {size} bytes, over {MAX_STREAM_POLICIES_LENGTH}"
                )));
            }
            let bytes = read_exact_vec(reader, size, "protoconf stream policy")?;
            stream_policies = Some(string_from_raw_bytes(bytes));
        }
        // Any further fields are a later node's, and are not read
        Ok(Protoconf {
            number_of_fields,
            max_recv_payload_length,
            stream_policies,
        })
    }

    /// Refuses what [`Protoconf::read`] would: no fields, or stream policies
    /// over [`MAX_STREAM_POLICIES_LENGTH`]. A count over two is written as
    /// two, since only two fields are written.
    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        if self.number_of_fields == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Protoconf has no fields",
            ));
        }
        // Only the two fields known here are written, so the count says two
        // even for a later node's protoconf that was read with more
        var_int::write(self.fields_written(), writer)?;
        writer.write_u32::<LittleEndian>(self.max_recv_payload_length)?;
        if self.number_of_fields >= 2 {
            let policies = self.policies();
            if policies.len() as u64 > MAX_STREAM_POLICIES_LENGTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Protoconf stream policies of {} bytes, over {MAX_STREAM_POLICIES_LENGTH}",
                        policies.len()
                    ),
                ));
            }
            var_int::write(policies.len() as u64, writer)?;
            writer.write_all(policies.as_bytes())?;
        }
        Ok(())
    }
}

impl Payload<Protoconf> for Protoconf {
    fn size(&self) -> usize {
        let mut size = var_int::size(self.fields_written()) + 4;
        if self.number_of_fields >= 2 {
            let policies = self.policies();
            size += var_int::size(policies.len() as u64) + policies.len();
        }
        size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn bytes(p: &Protoconf) -> Vec<u8> {
        let mut v = Vec::new();
        p.write(&mut v).unwrap();
        assert_eq!(v.len(), p.size());
        v
    }

    #[test]
    fn the_nodes_protoconf_round_trips() {
        let p = Protoconf::new(2_097_152, "BlockPriority,Default");
        let v = bytes(&p);
        assert_eq!(v[0], 2);
        assert_eq!(&v[1..5], &2_097_152u32.to_le_bytes());
        assert_eq!(Protoconf::read(&mut Cursor::new(&v)).unwrap(), p);
        p.validate().unwrap();
    }

    #[test]
    fn one_field_has_no_stream_policies() {
        let v = [1, 0, 0, 0x20, 0];
        let p = Protoconf::read(&mut Cursor::new(&v)).unwrap();
        assert_eq!(p.number_of_fields, 1);
        assert_eq!(p.max_recv_payload_length, 0x0020_0000);
        assert_eq!(p.stream_policies, None);
        p.validate().unwrap();
        assert_eq!(bytes(&p), v);
    }

    #[test]
    fn no_fields_is_rejected() {
        // The node throws on a count of 0 rather than read a length
        assert!(Protoconf::read(&mut Cursor::new(&[0, 0, 0, 0x20, 0])).is_err());
        let p = Protoconf {
            number_of_fields: 0,
            max_recv_payload_length: 0x0020_0000,
            stream_policies: None,
        };
        assert!(p.validate().is_err());
        assert!(p.write(&mut Vec::new()).is_err());
    }

    #[test]
    fn later_fields_are_ignored() {
        // A later node's protoconf, with a third field this one does not know
        let mut v = vec![3, 0, 0, 0x20, 0, 7];
        v.extend(b"Default");
        v.extend([0xde, 0xad]);
        let p = Protoconf::read(&mut Cursor::new(&v)).unwrap();
        assert_eq!(p.number_of_fields, 3);
        assert_eq!(p.stream_policies.as_deref(), Some("Default"));
        p.validate().unwrap();
        // Written with the two fields it has, and a count of two
        let written = bytes(&p);
        assert_eq!(written[0], 2);
        assert_eq!(written[1..], v[1..v.len() - 2]);
        let back = Protoconf::read(&mut Cursor::new(&written)).unwrap();
        assert_eq!(back.number_of_fields, 2);
        assert_eq!(back.stream_policies, p.stream_policies);
    }

    #[test]
    fn two_fields_without_policies_write_an_empty_string() {
        let p = Protoconf {
            number_of_fields: 2,
            max_recv_payload_length: MIN_MAX_RECV_PAYLOAD_LENGTH,
            stream_policies: None,
        };
        let v = bytes(&p);
        assert_eq!(v, [2, 0, 0, 0x10, 0, 0]);
        let back = Protoconf::read(&mut Cursor::new(&v)).unwrap();
        assert_eq!(back.stream_policies.as_deref(), Some(""));
    }

    #[test]
    fn stream_policies_are_limited() {
        let longest = "a".repeat(MAX_STREAM_POLICIES_LENGTH as usize);
        let p = Protoconf::new(MIN_MAX_RECV_PAYLOAD_LENGTH, &longest);
        assert_eq!(Protoconf::read(&mut Cursor::new(bytes(&p))).unwrap(), p);
        p.validate().unwrap();
        let too_long = Protoconf::new(MIN_MAX_RECV_PAYLOAD_LENGTH, &format!("{longest}a"));
        assert!(too_long.validate().is_err());
        // Not written, so nothing is sent that read refuses
        let mut v = Vec::new();
        let err = too_long.write(&mut v).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("651 bytes"), "{err}");
        // And refused when read
        let mut v = vec![2, 0, 0, 0x10, 0, 0xfd];
        v.extend(651u16.to_le_bytes());
        v.extend(format!("{longest}a").as_bytes());
        assert!(Protoconf::read(&mut Cursor::new(&v)).is_err());
        // The declared length is refused before any of it is read
        let mut v = vec![2, 0, 0, 0x10, 0, 0xfd];
        v.extend(651u16.to_le_bytes());
        assert!(Protoconf::read(&mut Cursor::new(&v)).is_err());
    }

    /// The node reads the stream policies as raw bytes and accepts any
    #[test]
    fn stream_policies_that_are_not_utf8_are_read() {
        let v = [2, 0, 0, 0x10, 0, 3, b'a', 0xff, b'b'];
        let p = Protoconf::read(&mut Cursor::new(&v)).unwrap();
        p.validate().unwrap();
        assert_eq!(p.stream_policies.as_deref(), Some("a?b"));
        // The longest, all invalid, still fits the limit once read
        let mut v = vec![2, 0, 0, 0x10, 0, 0xfd];
        v.extend((MAX_STREAM_POLICIES_LENGTH as u16).to_le_bytes());
        v.extend([0xff; MAX_STREAM_POLICIES_LENGTH as usize]);
        let p = Protoconf::read(&mut Cursor::new(&v)).unwrap();
        p.validate().unwrap();
        assert_eq!(
            p.stream_policies.unwrap().len() as u64,
            MAX_STREAM_POLICIES_LENGTH
        );
    }

    /// As the node's `ReadCompactSize`, a count in more bytes than it needs
    /// is refused
    #[test]
    fn a_non_canonical_field_count_is_refused() {
        let canonical = [
            2, 0, 0, 0x10, 0, 7, b'D', b'e', b'f', b'a', b'u', b'l', b't',
        ];
        Protoconf::read(&mut Cursor::new(&canonical)).unwrap();
        let mut v = vec![0xfd, 2, 0];
        v.extend(&canonical[1..]);
        assert!(Protoconf::read(&mut Cursor::new(&v)).is_err());
    }

    #[test]
    fn a_small_max_recv_payload_length_is_rejected() {
        let p = Protoconf::new(MIN_MAX_RECV_PAYLOAD_LENGTH - 1, DEFAULT_STREAM_POLICY);
        assert!(p.validate().is_err());
        Protoconf::new(MIN_MAX_RECV_PAYLOAD_LENGTH, DEFAULT_STREAM_POLICY)
            .validate()
            .unwrap();
    }
}
