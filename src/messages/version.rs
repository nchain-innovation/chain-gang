use serde::{Deserialize, Serialize};

use crate::messages::createstrm::{
    association_id_size, read_association_id, validate_association_id, write_association_id,
};
use crate::messages::message::Payload;
use crate::messages::node_addr::NodeAddr;
use crate::util::{read_exact_vec, string_from_raw_bytes, var_int, ChainGangError, Serializable};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io;
use std::io::{Read, Write};

/// Protocol version supported by this library: the node's (bitcoin-sv
/// v1.2.3 `version.h`)
pub const PROTOCOL_VERSION: u32 = 70016;

/// The first protocol version that reads `extmsg`, the extended message
/// header for payloads over `u32::MAX` bytes (the node's
/// `EXTENDED_PAYLOAD_VERSION`)
///
/// chain-gang reads an `extmsg`, but refuses a block-like one over
/// [`MAX_BLOCK_PAYLOAD_SIZE`](crate::messages::MAX_BLOCK_PAYLOAD_SIZE),
/// which every block-like `extmsg` from a node is.
pub const EXTENDED_PAYLOAD_VERSION: u32 = 70016;

/// Minimum protocol version supported by this library
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u32 = 70001;

/// The longest user agent a version message may carry, in bytes: the
/// node's `MAX_SUBVERSION_LENGTH`. The node drops a peer whose user agent
/// is longer.
pub const MAX_USER_AGENT_LENGTH: usize = 256;

/// Unknown IP address to use as a default
pub const UNKNOWN_IP: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1];

/// Service flag that node is not a full node. Used for SPV wallets.
pub const NODE_NONE: u64 = 0;

/// Service flag that node is a full node and implements all protocol features
pub const NODE_NETWORK: u64 = 1;

/// Service flag that node answers `getutxo` (BIP 64). Bitcoin SV does not.
pub const NODE_GETUTXO: u64 = 1 << 1;

/// Service flag that node handles bloom-filtered connections (BIP 111).
/// Without it, the node bans a peer that sends `filterload` or `filteradd`,
/// or disconnects it if its protocol version is below 70011.
pub const NODE_BLOOM: u64 = 1 << 2;

/// Service flag that node supports Xtreme Thinblocks
pub const NODE_XTHIN: u64 = 1 << 4;

/// Service flag that node follows the rules of the August 2017 fork (UAHF)
pub const NODE_BITCOIN_CASH: u64 = 1 << 5;

/// Version payload defining a node's capabilities
//#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]

pub struct Version {
    /// The protocol version being used by the node
    pub version: u32,
    /// Bitfield of features to be enabled for this connection
    pub services: u64,
    /// Time since the Unix epoch in seconds
    pub timestamp: i64,
    /// Network address of the node receiving this message
    pub recv_addr: NodeAddr,
    /// Network address of the node emitting this message.
    /// Read as the default when the message ends before it, as the node does.
    pub tx_addr: NodeAddr,
    /// A random nonce which can help a node detect a connection to itself.
    /// Read as 0 when the message ends before it, as the node does.
    pub nonce: u64,
    /// User agent string, of at most [`MAX_USER_AGENT_LENGTH`] bytes.
    /// Read as empty when the message ends before it, as the node does.
    ///
    /// The node reads the user agent as raw bytes and accepts any, so one
    /// that is not UTF-8 is read too: each byte that is not part of valid
    /// UTF-8 becomes `?`, keeping its length. A longer one is not written.
    pub user_agent: String,
    /// Height of the transmiting node's best block chain, or in the case of SPV wallets, block header chain.
    /// Read as -1 when the message ends before it, as the node does.
    pub start_height: i32,
    /// Whether the client wants to receive broadcast transactions before a filter is set.
    /// Read as true when the message ends before it, as the node does.
    pub relay: bool,
    /// ID to use to identify this new association
    ///
    /// Empty for none; written only when not empty. Its length is written as
    /// a CompactSize, as the node reads it.
    pub association_id: Vec<u8>,
}

impl Version {
    /// Checks if the version message is valid
    pub fn validate(&self) -> Result<(), ChainGangError> {
        if self.version < MIN_SUPPORTED_PROTOCOL_VERSION {
            let msg = format!("Unsupported protocol version: {}", self.version);
            return Err(ChainGangError::BadData(msg));
        }
        if self.user_agent.len() > MAX_USER_AGENT_LENGTH {
            return Err(ChainGangError::BadData(format!(
                "Version user agent of {} bytes, over {MAX_USER_AGENT_LENGTH}",
                self.user_agent.len()
            )));
        }
        // Remove timestamp validation
        // An ID of 0 or 1 bytes is the node's null ID: the peer supports
        // streams but has them off. Anything longer must be a UUID ID, as
        // with the node's default of multistreams on.
        if self.association_id.len() > 1 {
            validate_association_id(&self.association_id)?;
        }
        Ok(())
    }
}

/// The next byte, or `None` at the end of the payload
fn next_byte(reader: &mut dyn Read) -> Result<Option<u8>, ChainGangError> {
    match reader.read_u8() {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Serializable<Version> for Version {
    fn read(reader: &mut dyn Read) -> Result<Version, ChainGangError> {
        let mut ret = Version {
            ..Default::default()
        };
        ret.version = reader.read_u32::<LittleEndian>()?;
        ret.services = reader.read_u64::<LittleEndian>()?;
        ret.timestamp = reader.read_i64::<LittleEndian>()?;
        ret.recv_addr = NodeAddr::read(reader)?;
        // The node reads each field after the receiver's address only when
        // bytes remain (`net_processing.cpp`, `ProcessVersionMessage`): the
        // sender's address and nonce together, then the user agent, the
        // start height, the relay flag and the association ID. So a version
        // message may end after any of them, and the rest keep their
        // defaults.
        ret.start_height = -1;
        ret.relay = true;
        let Some(first) = next_byte(reader)? else {
            return Ok(ret);
        };
        let first = [first];
        let mut rest = first.as_slice().chain(&mut *reader);
        ret.tx_addr = NodeAddr::read(&mut rest)?;
        ret.nonce = rest.read_u64::<LittleEndian>()?;
        let Some(first) = next_byte(reader)? else {
            return Ok(ret);
        };
        let user_agent_size = var_int::read(&mut [first].chain(&mut *reader))?;
        // Refused before it is read, as the node's LIMITED_STRING does
        if user_agent_size > MAX_USER_AGENT_LENGTH as u64 {
            return Err(ChainGangError::BadData(format!(
                "Version user agent of {user_agent_size} bytes, over {MAX_USER_AGENT_LENGTH}"
            )));
        }
        let user_agent_bytes = read_exact_vec(reader, user_agent_size, "version user agent")?;
        ret.user_agent = string_from_raw_bytes(user_agent_bytes);
        let Some(first) = next_byte(reader)? else {
            return Ok(ret);
        };
        ret.start_height = [first].chain(&mut *reader).read_i32::<LittleEndian>()?;
        let Some(relay) = next_byte(reader)? else {
            return Ok(ret);
        };
        // A bool, which the node reads as true for any byte but zero
        ret.relay = relay != 0;
        // The association ID's length is a CompactSize
        if let Some(first) = next_byte(reader)? {
            ret.association_id = read_association_id(&mut [first].chain(reader))?;
        }
        Ok(ret)
    }

    /// Refuses, with nothing written, a user agent over
    /// [`MAX_USER_AGENT_LENGTH`], which [`Version::read`] and the node
    /// refuse: the node would disconnect the peer that sent it.
    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        if self.user_agent.len() > MAX_USER_AGENT_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Version user agent of {} bytes, over {MAX_USER_AGENT_LENGTH}",
                    self.user_agent.len()
                ),
            ));
        }
        self.write_unchecked(writer)
    }
}

impl Version {
    /// Writes the fields as they are, without the checks of `write`, so
    /// tests can build what a peer might send
    fn write_unchecked(&self, writer: &mut dyn Write) -> io::Result<()> {
        writer.write_u32::<LittleEndian>(self.version)?;
        writer.write_u64::<LittleEndian>(self.services)?;
        writer.write_i64::<LittleEndian>(self.timestamp)?;
        self.recv_addr.write(writer)?;
        self.tx_addr.write(writer)?;
        writer.write_u64::<LittleEndian>(self.nonce)?;
        var_int::write(self.user_agent.len() as u64, writer)?;
        writer.write_all(self.user_agent.as_bytes())?;
        writer.write_i32::<LittleEndian>(self.start_height)?;
        writer.write_u8(u8::from(self.relay))?;
        // Check to see if there is an association_id to write
        if !self.association_id.is_empty() {
            write_association_id(&self.association_id, writer)?;
        }
        Ok(())
    }
}

impl Payload<Version> for Version {
    fn size(&self) -> usize {
        33 + self.recv_addr.size()
            + self.tx_addr.size()
            + var_int::size(self.user_agent.len() as u64)
            + self.user_agent.len()
            // Check to see if there is an association_id to write
            + if !self.association_id.is_empty() {
                association_id_size(&self.association_id)
            } else {
                0
            }
    }
}

#[cfg(test)]
mod tests {
    use crate::util::{secs_since, Serializable};
    use std::time::UNIX_EPOCH;

    use super::*;
    use hex;
    use std::io::Cursor;

    /// The node's `PROTOCOL_VERSION` and `EXTENDED_PAYLOAD_VERSION`
    /// (`version.h`), as literals
    #[test]
    fn protocol_versions_are_the_nodes() {
        assert_eq!(PROTOCOL_VERSION, 70016);
        assert_eq!(EXTENDED_PAYLOAD_VERSION, 70016);
    }

    #[test]
    fn read_bytes() {
        let b = hex::decode("7f1101002500000000000000f2d2d25a00000000000000000000000000000000000000000000ffff2d32bffbdd1725000000000000000000000000000000000000000000000000008d501d3bb5369deb242f426974636f696e204142433a302e31362e30284542382e303b20626974636f7265292f6606080001".as_bytes()).unwrap();
        let v = Version::read(&mut Cursor::new(&b)).unwrap();
        assert!(v.version == 70015);
        assert!(v.services == 37);
        assert!(v.timestamp == 1523766002);
        assert!(v.recv_addr.services == 0);
        assert!(
            v.recv_addr.ip.octets() == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 45, 50, 191, 251]
        );
        assert!(v.recv_addr.port == 56599);
        assert!(v.tx_addr.services == 37);
        assert!(v.tx_addr.ip.octets() == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(v.tx_addr.port == 0);
        assert!(v.nonce == 16977786322265395341);
        assert!(v.user_agent == "/Bitcoin ABC:0.16.0(EB8.0; bitcore)/");
        assert!(v.start_height == 525926);
        assert!(v.relay);
    }

    /// The node reads the start height, relay flag and association ID only
    /// when bytes remain, and reads the relay flag as a bool: any byte but
    /// zero is true (#316).
    #[test]
    fn trailing_fields_are_read_as_the_node_reads_them() {
        let full = hex::decode("7f1101002500000000000000f2d2d25a00000000000000000000000000000000000000000000ffff2d32bffbdd1725000000000000000000000000000000000000000000000000008d501d3bb5369deb242f426974636f696e204142433a302e31362e30284542382e303b20626974636f7265292f6606080001").unwrap();
        // Ends after the user agent
        let to_agent = &full[..full.len() - 5];
        let v = Version::read(&mut Cursor::new(to_agent)).unwrap();
        assert_eq!((v.start_height, v.relay), (-1, true));
        assert!(v.association_id.is_empty());
        // Ends after the start height
        let to_height = &full[..full.len() - 1];
        let v = Version::read(&mut Cursor::new(to_height)).unwrap();
        assert_eq!((v.start_height, v.relay), (525926, true));
        for (byte, relay) in [(0u8, false), (1, true), (2, true), (0xff, true)] {
            let mut b = to_height.to_vec();
            b.push(byte);
            let v = Version::read(&mut Cursor::new(&b)).unwrap();
            assert_eq!(v.relay, relay, "relay byte {byte}");
            assert!(v.association_id.is_empty());
        }
        // Part of a start height is malformed
        for cut in 2..=4 {
            assert!(Version::read(&mut Cursor::new(&full[..full.len() - cut])).is_err());
        }
    }

    /// The sender's address with the nonce, and the user agent, are also
    /// read only when bytes remain, as the node reads them (#333 review)
    #[test]
    fn the_senders_address_nonce_and_user_agent_are_optional() {
        let full = hex::decode("7f1101002500000000000000f2d2d25a00000000000000000000000000000000000000000000ffff2d32bffbdd1725000000000000000000000000000000000000000000000000008d501d3bb5369deb242f426974636f696e204142433a302e31362e30284542382e303b20626974636f7265292f6606080001").unwrap();
        let whole = Version::read(&mut Cursor::new(&full)).unwrap();
        // version, services, timestamp and the receiver's address: 46 bytes
        let v = Version::read(&mut Cursor::new(&full[..46])).unwrap();
        assert_eq!(v.recv_addr, whole.recv_addr);
        assert_eq!((v.tx_addr, v.nonce), (NodeAddr::default(), 0));
        assert_eq!(v.user_agent, "");
        assert_eq!((v.start_height, v.relay), (-1, true));
        // Then the sender's address and nonce: 80 bytes
        let v = Version::read(&mut Cursor::new(&full[..80])).unwrap();
        assert_eq!((v.tx_addr, v.nonce), (whole.tx_addr.clone(), whole.nonce));
        assert_eq!(v.user_agent, "");
        assert_eq!((v.start_height, v.relay), (-1, true));
        // Part of the address and nonce, or of the user agent, is malformed
        for cut in [47, 72, 79, 81, 90] {
            assert!(
                Version::read(&mut Cursor::new(&full[..cut])).is_err(),
                "cut at {cut}"
            );
        }
        // Part of the receiver's address is malformed too
        assert!(Version::read(&mut Cursor::new(&full[..45])).is_err());
    }

    /// A user agent over the node's MAX_SUBVERSION_LENGTH is refused, from
    /// its declared length, as the node refuses it (#333 review)
    #[test]
    fn the_user_agent_is_limited_to_256_bytes() {
        let version = |len: usize| Version {
            version: MIN_SUPPORTED_PROTOCOL_VERSION,
            user_agent: "a".repeat(len),
            ..Default::default()
        };
        let longest = version(MAX_USER_AGENT_LENGTH);
        longest.validate().unwrap();
        let mut v = Vec::new();
        longest.write(&mut v).unwrap();
        assert_eq!(Version::read(&mut Cursor::new(&v)).unwrap(), longest);

        let too_long = version(MAX_USER_AGENT_LENGTH + 1);
        assert!(too_long.validate().is_err());
        // Not written, so nothing is sent that the node would refuse
        let mut v = Vec::new();
        let err = too_long.write(&mut v).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("257 bytes, over 256"), "{err}");
        assert!(v.is_empty(), "nothing may be written");
        // A peer could still send one: refused when read
        too_long.write_unchecked(&mut v).unwrap();
        let err = Version::read(&mut Cursor::new(&v)).unwrap_err().to_string();
        assert!(err.contains("257 bytes, over 256"), "{err}");
        // Refused on the declared length, before the bytes arrive
        let err = Version::read(&mut Cursor::new(&v[..83]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("257 bytes, over 256"), "{err}");
    }

    /// The node reads the user agent as raw bytes and accepts any (#333
    /// review)
    #[test]
    fn a_user_agent_that_is_not_utf8_is_read() {
        let base = Version {
            version: MIN_SUPPORTED_PROTOCOL_VERSION,
            user_agent: "/ab/".to_string(),
            start_height: 7,
            ..Default::default()
        };
        let mut v = Vec::new();
        base.write(&mut v).unwrap();
        // The user agent's length byte is at offset 80, its bytes at 81
        assert_eq!(v[80], 4);
        v[83] = 0xff;
        let read = Version::read(&mut Cursor::new(&v)).unwrap();
        read.validate().unwrap();
        assert_eq!(read.user_agent, "/a?/");
        assert_eq!(read.start_height, 7);
        // The longest, all invalid, is still within the limit once read
        let longest = Version {
            user_agent: "a".repeat(MAX_USER_AGENT_LENGTH),
            ..base
        };
        let mut v = Vec::new();
        longest.write(&mut v).unwrap();
        // A 3-byte length (0xfd 0x00 0x01) at 80, then the bytes
        assert_eq!(&v[80..83], &[0xfd, 0x00, 0x01]);
        v[83..83 + MAX_USER_AGENT_LENGTH].fill(0xff);
        let read = Version::read(&mut Cursor::new(&v)).unwrap();
        read.validate().unwrap();
        assert_eq!(read.user_agent, "?".repeat(MAX_USER_AGENT_LENGTH));
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let m = Version {
            version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: 77,
            timestamp: 1234,
            recv_addr: NodeAddr {
                ..Default::default()
            },
            tx_addr: NodeAddr {
                ..Default::default()
            },
            nonce: 99,
            user_agent: "dummy".to_string(),
            start_height: 22,
            relay: true,
            association_id: vec![1, 2, 3, 4],
        };
        m.write(&mut v).unwrap();
        assert!(v.len() == m.size());
        assert!(Version::read(&mut Cursor::new(&v)).unwrap() == m);
    }

    #[test]
    fn validate() {
        let m = Version {
            version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: 77,
            timestamp: secs_since(UNIX_EPOCH) as i64,
            recv_addr: NodeAddr {
                ..Default::default()
            },
            tx_addr: NodeAddr {
                ..Default::default()
            },
            nonce: 99,
            user_agent: "dummy".to_string(),
            start_height: 22,
            relay: true,
            ..Default::default()
        };
        // Valid
        assert!(m.validate().is_ok());
        // Unsupported version
        let m2 = Version {
            version: 0,
            ..m.clone()
        };
        assert!(m2.validate().is_err());
        // Bad timestamp - should be ignored
        let m3 = Version {
            timestamp: 0,
            ..m.clone()
        };
        assert!(m3.validate().is_ok());
    }

    fn with_id(association_id: Vec<u8>) -> Version {
        Version {
            version: MIN_SUPPORTED_PROTOCOL_VERSION,
            user_agent: "dummy".to_string(),
            association_id,
            ..Default::default()
        }
    }

    /// The node reads a version's association ID with a CompactSize length
    /// (`LIMITED_BYTE_VEC`). A single byte is the same below 253; past that
    /// chain-gang wrote a wrong length, and past 255 `write` panicked.
    #[test]
    fn association_id_length_is_a_compact_size() {
        for (len, prefix) in [
            (252, vec![252]),
            (253, vec![0xfd, 253, 0]),
            (300, vec![0xfd, 0x2c, 0x01]),
        ] {
            let m = with_id(vec![9; len]);
            let mut v = Vec::new();
            m.write(&mut v).unwrap();
            let end = v.len() - len;
            assert_eq!(v[end - prefix.len()..end], prefix[..], "{len}");
            assert_eq!(v.len(), m.size(), "{len}");
            assert_eq!(Version::read(&mut Cursor::new(&v)).unwrap(), m, "{len}");
        }
    }

    /// The node always writes the association ID field, as a zero length when
    /// it has none, and a version may also end before it. Both read as no ID.
    #[test]
    fn association_id_absent_or_empty() {
        let m = with_id(vec![]);
        let mut v = Vec::new();
        m.write(&mut v).unwrap();
        assert_eq!(v.len(), m.size());
        assert_eq!(Version::read(&mut Cursor::new(&v)).unwrap(), m);
        v.push(0);
        assert_eq!(Version::read(&mut Cursor::new(&v)).unwrap(), m);
    }

    /// With multistreams on, the node's default, it accepts an ID of 0 or 1
    /// bytes as "streams disabled" and otherwise only a UUID ID: type byte 0,
    /// then exactly 16 bytes (`AssociationID::Make`). chain-gang checked none.
    #[test]
    fn association_id_is_validated_as_the_node_does() {
        let mut uuid = vec![0];
        uuid.extend(1..=16);
        for id in [vec![], vec![0], vec![7], uuid.clone()] {
            assert!(with_id(id.clone()).validate().is_ok(), "{id:02x?}");
        }
        let mut other_type = uuid.clone();
        other_type[0] = 1;
        for id in [
            other_type,
            uuid[..16].to_vec(),
            [uuid, vec![0]].concat(),
            vec![0; 130],
        ] {
            assert!(with_id(id.clone()).validate().is_err(), "{id:02x?}");
        }
    }
}
