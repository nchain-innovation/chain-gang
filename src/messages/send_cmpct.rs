use crate::messages::message::Payload;
use crate::util::{ChainGangError, Serializable};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io;
use std::io::{Read, Write};

/// A peer's compact block support (BIP152): the version it supports, and
/// whether it wants new blocks announced with `cmpctblock`
///
/// A BSV node sends `enable` 0 and `version` 1: it supports version 1 but
/// does not ask for announcements by `cmpctblock` (`net_processing.cpp`).
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct SendCmpct {
    /// Whether the sender wants new blocks announced with `cmpctblock`
    /// rather than `inv` or `headers`. Any non-zero byte is true, as the node
    /// reads a `bool`.
    pub enable: u8,
    /// The compact block version; 1 is the only one BSV has
    pub version: u64,
}

impl SendCmpct {
    /// Size of the SendCmpct payload in bytes
    pub const SIZE: usize = 9;

    /// Whether the sender supports version 1 compact blocks. The node acts
    /// on a `sendcmpct` only for this version, and ignores any other.
    pub fn supports_version_1(&self) -> bool {
        self.version == 1
    }

    /// Whether the sender wants new blocks announced with `cmpctblock`
    pub fn announce(&self) -> bool {
        self.enable != 0
    }

    /// Whether the sender supports version 1 and wants announcements by
    /// `cmpctblock`. This is false for a BSV node, which supports compact
    /// blocks without asking for those announcements: use
    /// [`SendCmpct::supports_version_1`] to know whether it supports them.
    pub fn use_cmpctblock(&self) -> bool {
        self.supports_version_1() && self.announce()
    }
}

impl Serializable<SendCmpct> for SendCmpct {
    fn read(reader: &mut dyn Read) -> Result<SendCmpct, ChainGangError> {
        let enable = reader.read_u8()?;
        let version = reader.read_u64::<LittleEndian>()?;
        Ok(SendCmpct { enable, version })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        writer.write_u8(self.enable)?;
        writer.write_u64::<LittleEndian>(self.version)
    }
}

impl Payload<SendCmpct> for SendCmpct {
    fn size(&self) -> usize {
        SendCmpct::SIZE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex;
    use std::io::Cursor;

    #[test]
    fn read_bytes() {
        let b = hex::decode("000100000000000000".as_bytes()).unwrap();
        let f = SendCmpct::read(&mut Cursor::new(&b)).unwrap();
        assert!(f.enable == 0);
        assert!(f.version == 1);
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let s = SendCmpct {
            enable: 1,
            version: 1,
        };
        s.write(&mut v).unwrap();
        assert!(v.len() == s.size());
        assert!(SendCmpct::read(&mut Cursor::new(&v)).unwrap() == s);
    }
}
