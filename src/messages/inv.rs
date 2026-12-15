use crate::messages::inv_vect::InvVect;
use crate::messages::message::{Payload, MAX_PAYLOAD_SIZE};
use crate::util::{bounded_capacity, var_int, ChainGangError, Serializable};
use std::fmt;
use std::io;
use std::io::{Read, Write};

/// Maximum number of objects in an inv, getdata or notfound message: as many
/// as fit in [`MAX_PAYLOAD_SIZE`], the limit `Peer` advertises in its
/// protoconf. The node sizes the invs it sends from the advertised limit
/// (`net_processing.cpp`), so a smaller cap here would refuse what it sends.
pub const MAX_INV_ENTRIES: usize = (MAX_PAYLOAD_SIZE as usize - 9) / InvVect::SIZE;

/// Inventory payload describing objects a node knows about
#[derive(Default, PartialEq, Eq, Hash, Clone)]
pub struct Inv {
    /// List of objects announced
    pub objects: Vec<InvVect>,
}

impl Serializable<Inv> for Inv {
    fn read(reader: &mut dyn Read) -> Result<Inv, ChainGangError> {
        let num_objects = var_int::read(reader)? as usize;
        if num_objects > MAX_INV_ENTRIES {
            let msg = format!("Num objects exceeded maximum: {num_objects}");
            return Err(ChainGangError::BadData(msg));
        }
        let mut objects = Vec::with_capacity(bounded_capacity(num_objects as u64));
        for _ in 0..num_objects {
            objects.push(InvVect::read(reader)?);
        }
        Ok(Inv { objects })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        var_int::write(self.objects.len() as u64, writer)?;
        for object in self.objects.iter() {
            object.write(writer)?;
        }
        Ok(())
    }
}

impl Payload<Inv> for Inv {
    fn size(&self) -> usize {
        var_int::size(self.objects.len() as u64) + InvVect::SIZE * self.objects.len()
    }
}

impl fmt::Debug for Inv {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.objects.len() <= 3 {
            f.debug_struct("Inv")
                .field("objects", &self.objects)
                .finish()
        } else {
            let s = format!("[<{} inventory vectors>]", self.objects.len());
            f.debug_struct("Inv").field("objects", &s).finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::inv_vect::{INV_VECT_BLOCK, INV_VECT_TX};
    use crate::util::Hash256;
    use std::io::Cursor;

    #[test]
    fn write_read() {
        let iv1 = InvVect {
            obj_type: INV_VECT_TX,
            hash: Hash256([8; 32]),
        };
        let iv2 = InvVect {
            obj_type: INV_VECT_BLOCK,
            hash: Hash256([9; 32]),
        };
        let mut inv = Inv {
            objects: Vec::new(),
        };
        inv.objects.push(iv1);
        inv.objects.push(iv2);
        let mut v = Vec::new();
        inv.write(&mut v).unwrap();
        assert!(v.len() == inv.size());
        assert!(Inv::read(&mut Cursor::new(&v)).unwrap() == inv);
    }

    #[test]
    fn too_many_objects() {
        // Refused on the count alone, before any object is read
        let mut v = Vec::new();
        var_int::write(MAX_INV_ENTRIES as u64 + 1, &mut v).unwrap();
        let err = Inv::read(&mut Cursor::new(&v)).unwrap_err().to_string();
        assert!(err.contains("exceeded maximum"), "{err}");
    }

    /// The cap is as many entries as fit in the limit Peer advertises, so
    /// the largest inv the node sends (sized from the smaller of its 8 MiB
    /// send limit and our advertised limit) is read
    #[test]
    fn the_cap_follows_the_advertised_limit() {
        let fits = |n: usize| var_int::size(n as u64) + n * InvVect::SIZE;
        assert!(fits(MAX_INV_ENTRIES) <= MAX_PAYLOAD_SIZE as usize);
        assert!(fits(MAX_INV_ENTRIES + 1) > MAX_PAYLOAD_SIZE as usize);
        let nodes = (8 << 20) / InvVect::SIZE;
        assert!(nodes > 50_000);
        let inv = Inv {
            objects: vec![
                InvVect {
                    obj_type: INV_VECT_TX,
                    hash: Hash256([8; 32]),
                };
                nodes
            ],
        };
        let mut v = Vec::new();
        inv.write(&mut v).unwrap();
        assert_eq!(Inv::read(&mut Cursor::new(&v)).unwrap(), inv);
    }
}
