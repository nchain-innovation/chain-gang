use std::fmt;
use std::io;
use std::io::{Cursor, Read, Write};
use std::str;

use crate::messages;
use crate::util::{read_exact_vec, ChainGangError, Serializable};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use sha2::{Digest, Sha256};

/* Constants for the max size buffer that can the read() function
 ** Problem is the read() from socket function
 ** https://www.ibm.com/docs/en/zos/2.1.0?topic=functions-read-read-from-file-socket
 ** This states that the size of the buffer can not be greater than INT_MAX (+2147483647)
 */

/// The extended fields of an `extmsg` header (protocol 70016): the real
/// command and a 64-bit payload size
///
/// As the node's `CExtendedMessageHeader`. The node sends a message this way
/// when its payload is over `u32::MAX` bytes, and only to a peer whose
/// version is at least [`EXTENDED_PAYLOAD_VERSION`]. Its payload has no
/// checksum.
///
/// [`EXTENDED_PAYLOAD_VERSION`]: messages::EXTENDED_PAYLOAD_VERSION
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct ExtendedMessageHeader {
    /// The command of the message carried
    pub command: [u8; 12],
    /// Its payload size
    pub payload_size: u64,
}

/// Header that begins all messages
#[derive(Default, PartialEq, Eq, Hash, Clone)]
pub struct MessageHeader {
    /// Magic bytes indicating the network type
    pub magic: [u8; 4],
    /// Command name: `extmsg` for an extended message
    pub command: [u8; 12],
    /// Payload size, which an extended message does not use
    pub payload_size: u32,
    /// First 4 bytes of SHA256(SHA256(payload)), which an extended message
    /// does not use
    pub checksum: [u8; 4],
    /// For an `extmsg`, its real command and payload size
    pub extended: Option<ExtendedMessageHeader>,
}

/// Whether a header's command makes it an extended header: as the node's
/// `CMessageHeader::IsExtended` (`protocol.cpp`), any command starting with
/// `extmsg`
pub fn is_extmsg(command: &[u8; 12]) -> bool {
    command.starts_with(b"extmsg")
}

impl MessageHeader {
    /// Size of the message header in bytes
    pub const SIZE: usize = 24;

    /// Size of an extended (`extmsg`) message header in bytes
    pub const EXTENDED_SIZE: usize = 44;

    /// Returns the size of the header in bytes
    pub fn size(&self) -> usize {
        if self.extended.is_some() {
            MessageHeader::EXTENDED_SIZE
        } else {
            MessageHeader::SIZE
        }
    }

    /// The command of the message: for an `extmsg`, the command it carries
    pub fn message_command(&self) -> [u8; 12] {
        match &self.extended {
            Some(ext) => ext.command,
            None => self.command,
        }
    }

    /// The payload size: for an `extmsg`, its 64-bit size
    pub fn payload_len(&self) -> u64 {
        match &self.extended {
            Some(ext) => ext.payload_size,
            None => u64::from(self.payload_size),
        }
    }

    /// Checks if the header is valid
    ///
    /// `magic` - Expected magic bytes for the network
    /// `max_size` - Max size in bytes for the payload of a command without a
    /// limit of its own (see [`MessageHeader::max_payload_size`])
    pub fn validate(&self, magic: [u8; 4], max_size: u32) -> Result<(), ChainGangError> {
        if self.magic != magic {
            let msg = format!("Bad magic: {:?}", self.magic);
            return Err(ChainGangError::BadData(msg));
        }
        if self.payload_len() > self.max_payload_len(max_size) {
            let msg = format!("Bad size: {:?}", self.payload_len());
            return Err(ChainGangError::BadData(msg));
        }
        Ok(())
    }

    /// The largest payload accepted for this header's command, as
    /// [`MessageHeader::max_payload_size`], with block-like commands
    /// (`block`, `cmpctblock` and `blocktxn`) limited to
    /// [`MAX_BLOCK_PAYLOAD_SIZE`]
    ///
    /// [`MAX_BLOCK_PAYLOAD_SIZE`]: messages::MAX_BLOCK_PAYLOAD_SIZE
    pub fn max_payload_len(&self, default_max: u32) -> u64 {
        use messages::commands::{BLOCK, BLOCKTXN, CMPCTBLOCK};
        match self.message_command() {
            BLOCK | CMPCTBLOCK | BLOCKTXN => messages::MAX_BLOCK_PAYLOAD_SIZE,
            _ => u64::from(self.max_payload_size(default_max)),
        }
    }

    /// The largest payload accepted for this header's command
    ///
    /// As the node's `GetMaxMessageLength` (bitcoin-sv `src/protocol.cpp`),
    /// for the commands chain-gang parses:
    /// - `tx` and `datareftx`: [`MAX_TX_PAYLOAD_SIZE`], the consensus maximum
    ///   transaction size after Genesis;
    /// - `getblocktxn`: [`MAX_GETBLOCKTXN_PAYLOAD_SIZE`];
    /// - `protoconf`: [`MAX_PROTOCONF_PAYLOAD_SIZE`], 1 MiB;
    /// - `block`, `cmpctblock` and `blocktxn`: the node uses its maximum
    ///   block size; chain-gang has none, so these are limited only by the
    ///   `u32` size field;
    /// - everything else, `hdrsen` and `dsdetected` included: `default_max`.
    ///
    /// The node treats `hdrsen` as block-like too, but chain-gang keeps it
    /// to `default_max`. chain-gang does not send `gethdrsen`, so any
    /// `hdrsen` it receives is unasked for, and one parses into some nine
    /// times its size. An honest node cuts an `hdrsen` at the receiver's
    /// advertised protoconf limit (`net_processing.cpp`), which `Peer` sets
    /// to `default_max`, so it never needs more.
    ///
    /// [`MAX_BLOCK_PAYLOAD_SIZE`]: messages::MAX_BLOCK_PAYLOAD_SIZE
    /// [`MAX_TX_PAYLOAD_SIZE`]: messages::MAX_TX_PAYLOAD_SIZE
    /// [`MAX_GETBLOCKTXN_PAYLOAD_SIZE`]: messages::MAX_GETBLOCKTXN_PAYLOAD_SIZE
    /// [`MAX_PROTOCONF_PAYLOAD_SIZE`]: messages::MAX_PROTOCONF_PAYLOAD_SIZE
    pub fn max_payload_size(&self, default_max: u32) -> u32 {
        use messages::commands::{
            BLOCK, BLOCKTXN, CMPCTBLOCK, DATAREFTX, GETBLOCKTXN, PROTOCONF, TX,
        };
        match self.message_command() {
            TX | DATAREFTX => messages::MAX_TX_PAYLOAD_SIZE,
            GETBLOCKTXN => messages::MAX_GETBLOCKTXN_PAYLOAD_SIZE,
            PROTOCONF => messages::MAX_PROTOCONF_PAYLOAD_SIZE,
            BLOCK | CMPCTBLOCK | BLOCKTXN => u32::MAX,
            _ => default_max,
        }
    }

    /// Reads the payload and verifies its checksum
    pub fn payload(&self, reader: &mut dyn Read) -> Result<Vec<u8>, ChainGangError> {
        // payload_size may be up to u32::MAX for block-like commands and
        // 1 GB for tx (see max_payload_size), so this must not be trusted to
        // size an allocation before the bytes arrive.
        let p = read_exact_vec(reader, self.payload_len(), "message payload")?;
        self.verify_checksum(&p)?;
        Ok(p)
    }

    /// Checks `payload` against the header's checksum: the first 4 bytes of
    /// SHA256(SHA256(payload)). An extended message has no checksum, as in
    /// the node.
    pub fn verify_checksum(&self, payload: &[u8]) -> Result<(), ChainGangError> {
        if self.extended.is_some() {
            return Ok(());
        }
        let h = Sha256::digest(Sha256::digest(payload));
        if h[..4] != self.checksum {
            let msg = format!("Bad checksum: {:?} != {:?}", &h[..4], self.checksum);
            return Err(ChainGangError::BadData(msg));
        }
        Ok(())
    }
}

impl Serializable<MessageHeader> for MessageHeader {
    fn read(reader: &mut dyn Read) -> Result<MessageHeader, ChainGangError> {
        // Read all the bytes at once so that the stream doesn't get in a partially-read state
        let mut p = vec![0; MessageHeader::SIZE];
        reader.read_exact(p.as_mut())?;
        let mut c = Cursor::new(p);

        // Now parse the results from the stream
        let mut ret = MessageHeader {
            ..Default::default()
        };
        c.read_exact(&mut ret.magic)?;
        c.read_exact(&mut ret.command)?;
        ret.payload_size = c.read_u32::<LittleEndian>()?;
        c.read_exact(&mut ret.checksum)?;

        if is_extmsg(&ret.command) {
            let mut p = [0u8; MessageHeader::EXTENDED_SIZE - MessageHeader::SIZE];
            reader.read_exact(&mut p)?;
            let mut c = Cursor::new(p);
            let mut ext = ExtendedMessageHeader::default();
            c.read_exact(&mut ext.command)?;
            ext.payload_size = c.read_u64::<LittleEndian>()?;
            ret.extended = Some(ext);
        }

        Ok(ret)
    }

    /// Refuses a header whose `extended` fields disagree with its command,
    /// since [`MessageHeader::read`] reads the extended fields exactly when
    /// the command starts with `extmsg`. Nothing is written when it is
    /// refused.
    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        if is_extmsg(&self.command) != self.extended.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an extmsg header needs its extended fields, and only an extmsg header has them",
            ));
        }
        writer.write_all(&self.magic)?;
        writer.write_all(&self.command)?;
        writer.write_u32::<LittleEndian>(self.payload_size)?;
        writer.write_all(&self.checksum)?;
        if let Some(ext) = &self.extended {
            writer.write_all(&ext.command)?;
            writer.write_u64::<LittleEndian>(ext.payload_size)?;
        }
        Ok(())
    }
}

// Prints so the command is easier to read
impl fmt::Debug for MessageHeader {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let command = match str::from_utf8(&self.command) {
            Ok(s) => s.to_string(),
            Err(_) => format!("Not Ascii ({:?})", self.command),
        };
        write!(
            f,
            "Header {{ magic: {:?}, command: {:?}, payload_size: {}, checksum: {:?}",
            self.magic, command, self.payload_size, self.checksum
        )?;
        if let Some(ext) = &self.extended {
            write!(
                f,
                ", extended: {{ command: {:?}, payload_size: {} }}",
                String::from_utf8_lossy(&ext.command).trim_end_matches('\0'),
                ext.payload_size
            )?;
        }
        write!(f, " }}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex;
    use std::io::Cursor;

    /// The extended fields are written exactly when the command is extmsg,
    /// as read expects; a header where they disagree is not written
    #[test]
    fn extended_fields_must_agree_with_the_command() {
        let ext = Some(ExtendedMessageHeader {
            command: messages::commands::PING,
            payload_size: 8,
        });
        for (command, extended) in [
            (messages::commands::EXTMSG, None),
            (messages::commands::PING, ext.clone()),
        ] {
            let h = MessageHeader {
                command,
                extended,
                ..Default::default()
            };
            let mut v = Vec::new();
            let err = h.write(&mut v).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(v.is_empty(), "nothing may be written");
        }
        for (command, extended, len) in [
            (
                messages::commands::EXTMSG,
                ext,
                MessageHeader::EXTENDED_SIZE,
            ),
            (messages::commands::PING, None, MessageHeader::SIZE),
        ] {
            let h = MessageHeader {
                command,
                extended,
                ..Default::default()
            };
            let mut v = Vec::new();
            h.write(&mut v).unwrap();
            assert_eq!(v.len(), len);
            assert_eq!(MessageHeader::read(&mut Cursor::new(&v)).unwrap(), h);
        }
    }

    /// Only a command that starts with all six bytes of `extmsg` is
    /// extended: one that starts `extms` and goes on otherwise is a plain
    /// 24-byte header
    #[test]
    fn a_command_starting_extms_but_not_extmsg_is_not_extended() {
        for command in [
            *b"extms\0\0\0\0\0\0\0",
            *b"extmsa\0\0\0\0\0\0",
            *b"extmsG\0\0\0\0\0\0",
        ] {
            assert!(!is_extmsg(&command), "{command:?}");
            let h = MessageHeader {
                command,
                payload_size: 3,
                ..Default::default()
            };
            let mut v = Vec::new();
            h.write(&mut v).unwrap();
            assert_eq!(v.len(), MessageHeader::SIZE);
            // Followed by bytes that would be an extended header's fields:
            // the header ends after 24 bytes and does not read them
            v.extend([0xff; MessageHeader::EXTENDED_SIZE - MessageHeader::SIZE]);
            let mut c = Cursor::new(&v);
            assert_eq!(MessageHeader::read(&mut c).unwrap(), h);
            assert_eq!(c.position(), MessageHeader::SIZE as u64);
        }
        assert!(is_extmsg(b"extmsg\0\0\0\0\0\0"));
    }

    #[test]
    fn read_bytes() {
        let b = hex::decode("f9beb4d976657273696f6e00000000007a0000002a1957bb".as_bytes()).unwrap();
        let h = MessageHeader::read(&mut Cursor::new(&b)).unwrap();
        assert!(h.magic == [0xf9, 0xbe, 0xb4, 0xd9]);
        assert!(h.command == *b"version\0\0\0\0\0");
        assert!(h.payload_size == 122);
        assert!(h.checksum == [0x2a, 0x19, 0x57, 0xbb]);
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let h = MessageHeader {
            magic: [0x00, 0x01, 0x02, 0x03],
            command: *b"command\0\0\0\0\0",
            payload_size: 42,
            checksum: [0xa0, 0xa1, 0xa2, 0xa3],
            extended: None,
        };
        h.write(&mut v).unwrap();
        assert!(v.len() == h.size());
        assert!(MessageHeader::read(&mut Cursor::new(&v)).unwrap() == h);
    }

    #[test]
    fn validate() {
        let magic = [0xa0, 0xa1, 0xa2, 0xa3];
        let h = MessageHeader {
            magic,
            command: *b"verack\0\0\0\0\0\0",
            payload_size: 88,
            checksum: [0x12, 0x34, 0x56, 0x78],
            extended: None,
        };
        // Valid
        assert!(h.validate(magic, 100).is_ok());
        // Bad magic
        let bad_magic = [0xb0, 0xb1, 0xb2, 0xb3];
        assert!(h.validate(bad_magic, 100).is_err());
        // Bad size
        assert!(h.validate(magic, 50).is_err());
        // Block messages are limited only by the u32 size field
        let h = MessageHeader {
            magic,
            command: *b"block\0\0\0\0\0\0\0",
            payload_size: 0x80000000,
            checksum: [0x12, 0x34, 0x56, 0x78],
            extended: None,
        };
        assert!(h.validate(magic, 50).is_ok());
    }

    #[test]
    fn payload() {
        let p = [0x22, 0x33, 0x44, 0x00, 0x11, 0x22, 0x45, 0x67, 0x89];
        // let hash = hash.as_ref();
        let hash = Sha256::digest(p);
        let hash = Sha256::digest(hash);

        let checksum = [hash[0], hash[1], hash[2], hash[3]];
        let header = MessageHeader {
            magic: [0x00, 0x00, 0x00, 0x00],
            command: *b"version\0\0\0\0\0",
            payload_size: p.len() as u32,
            checksum,
            extended: None,
        };
        // Valid
        let v = header.payload(&mut Cursor::new(&p)).unwrap();
        assert!(v.as_ref() == p);
        // Bad checksum
        let p2 = [0xf2, 0xf3, 0xf4, 0xf0, 0xf1, 0xf2, 0xf5, 0xf7, 0xf9];
        assert!(header.payload(&mut Cursor::new(&p2)).is_err());
    }
}
