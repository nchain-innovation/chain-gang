//! Functions to read and write variable length integers

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io;
use std::io::{Read, Write};

/// Returns the number of bytes required
pub fn size(n: u64) -> usize {
    if n <= 252 {
        1
    } else if n <= 0xffff {
        3
    } else if n <= 0xffffffff {
        5
    } else {
        9
    }
}

/// Writes the var int to bytes
///
/// Values above [`MAX_SIZE`] are written in the 9-byte form, for 64-bit fields
/// such as BIP155 `addrv2` services. The node refuses them as a count or
/// length, and [`read`] does too, so a count or length must not exceed it.
pub fn write(n: u64, writer: &mut dyn Write) -> io::Result<()> {
    if n <= 252 {
        writer.write_u8(n as u8)?;
    } else if n <= 0xffff {
        writer.write_u8(0xfd)?;
        writer.write_u16::<LittleEndian>(n as u16)?;
    } else if n <= 0xffffffff {
        writer.write_u8(0xfe)?;
        writer.write_u32::<LittleEndian>(n as u32)?;
    } else {
        writer.write_u8(0xff)?;
        writer.write_u64::<LittleEndian>(n)?;
    }
    Ok(())
}

/// The largest value [`read`] accepts: the node's `MAX_SIZE`
/// (`serialize.h`, bitcoin-sv v1.2.3).
pub const MAX_SIZE: u64 = u32::MAX as u64;

/// Reads a var int as the node's `ReadCompactSize` does.
///
/// A value written in more bytes than it needs, such as `fd 01 00` for 1, is
/// an `InvalidData` error ("non-canonical"): accepting it would let the same
/// value be read from different bytes, so a transaction could hash to a
/// different txid than its sender computed. A value above [`MAX_SIZE`] is an
/// `InvalidData` error too ("size too large").
pub fn read(reader: &mut dyn Read) -> io::Result<u64> {
    let n = read_unbounded(reader)?;
    if n > MAX_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("var_int {n} is above {MAX_SIZE} (size too large)"),
        ));
    }
    Ok(n)
}

/// Reads a canonical var int of any size, for a 64-bit field such as BIP155
/// `addrv2` services. Lengths and counts should use [`read`].
pub fn read_unbounded(reader: &mut dyn Read) -> io::Result<u64> {
    let n0 = reader.read_u8()?;
    let (n, min) = match n0 {
        0xff => (reader.read_u64::<LittleEndian>()?, 0x1_0000_0000),
        0xfe => (reader.read_u32::<LittleEndian>()? as u64, 0x1_0000),
        0xfd => (reader.read_u16::<LittleEndian>()? as u64, 0xfd),
        _ => return Ok(n0 as u64),
    };
    if n < min {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("non-canonical var_int: {n} written with prefix {n0:#04x}"),
        ));
    }
    Ok(n)
}

/// Reads a var int as [`read`] does, or `None` if the data ends first.
///
/// For a trailing field that a sender may leave out. Any other error, such as
/// a non-canonical encoding, is still an error.
pub fn read_optional(reader: &mut dyn Read) -> io::Result<Option<u64>> {
    match read(reader) {
        Ok(n) => Ok(Some(n)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    #[test]
    fn size() {
        assert!(super::size(0) == 1);
        assert!(super::size(253) == 3);
        assert!(super::size(u16::MAX as u64) == 3);
        assert!(super::size(u32::MAX as u64) == 5);
        assert!(super::size(u64::MAX) == 9);
    }

    #[test]
    fn write_read() {
        for n in [0, 252, 253, u16::MAX as u64, 0x10000, u32::MAX as u64] {
            write_read_value(n);
        }
        for n in [1 << 32, u64::MAX] {
            let mut v = Vec::new();
            super::write(n, &mut v).unwrap();
            assert_eq!(super::read_unbounded(&mut Cursor::new(&v)).unwrap(), n);
        }
    }

    fn write_read_value(n: u64) {
        let mut v = Vec::new();
        super::write(n, &mut v).unwrap();
        assert_eq!(v.len(), super::size(n));
        assert_eq!(super::read(&mut Cursor::new(&v)).unwrap(), n);
        assert_eq!(super::read_unbounded(&mut Cursor::new(&v)).unwrap(), n);
    }

    fn read(bytes: &[u8]) -> std::io::Result<u64> {
        super::read(&mut Cursor::new(bytes))
    }

    fn assert_invalid(result: std::io::Result<u64>, reason: &str) {
        match result {
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{e}");
                assert!(e.to_string().contains(reason), "{e}");
            }
            Ok(n) => panic!("expected {reason:?}, read {n}"),
        }
    }

    /// As the node's `ReadCompactSize`: a value written in more bytes than it
    /// needs is "non-canonical" (#316). Each boundary on both sides.
    #[test]
    fn non_canonical_encodings_are_rejected() {
        assert_invalid(read(&[0xfd, 0xfc, 0x00]), "non-canonical");
        assert_eq!(read(&[0xfd, 0xfd, 0x00]).unwrap(), 253);
        assert_invalid(read(&[0xfd, 0x00, 0x00]), "non-canonical");
        assert_invalid(read(&[0xfe, 0xff, 0xff, 0x00, 0x00]), "non-canonical");
        assert_eq!(read(&[0xfe, 0x00, 0x00, 0x01, 0x00]).unwrap(), 0x10000);
        assert_invalid(
            read(&[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]),
            "non-canonical",
        );
        assert_invalid(read(&[0xff, 0, 0, 0, 0, 0, 0, 0, 0]), "non-canonical");
        let unbounded = |bytes: &[u8]| super::read_unbounded(&mut Cursor::new(bytes));
        assert_invalid(unbounded(&[0xfd, 0xfc, 0x00]), "non-canonical");
        assert_invalid(unbounded(&[0xfe, 0xff, 0xff, 0x00, 0x00]), "non-canonical");
        assert_invalid(
            unbounded(&[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]),
            "non-canonical",
        );
        assert_eq!(unbounded(&[0xff, 0, 0, 0, 0, 1, 0, 0, 0]).unwrap(), 1 << 32);
    }

    /// The node's `MAX_SIZE` is `u32::MAX`: a larger value is "size too large",
    /// even when canonical.
    #[test]
    fn values_above_u32_are_too_large() {
        assert_eq!(
            read(&[0xfe, 0xff, 0xff, 0xff, 0xff]).unwrap(),
            u32::MAX as u64
        );
        assert_invalid(read(&[0xff, 0, 0, 0, 0, 1, 0, 0, 0]), "too large");
        assert_invalid(read(&[0xff; 9]), "too large");
    }

    /// `read_optional` returns `None` only when the data has run out.
    #[test]
    fn read_optional_is_none_only_at_the_end() {
        let optional = |bytes: &[u8]| super::read_optional(&mut Cursor::new(bytes));
        assert_eq!(optional(&[]).unwrap(), None);
        assert_eq!(optional(&[0xfd, 0x01]).unwrap(), None);
        assert_eq!(optional(&[5]).unwrap(), Some(5));
        assert!(optional(&[0xfd, 0x05, 0x00]).is_err());
    }
}
