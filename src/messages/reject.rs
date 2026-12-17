use crate::messages::message::Payload;
use crate::util::{read_exact_vec, var_int, ChainGangError, Hash256, Serializable};
use byteorder::{ReadBytesExt, WriteBytesExt};
use std::fmt;
use std::io;
use std::io::{Cursor, Read, Write};

// Message rejection error codes
/// Message could not be decoded / is malformed
pub const REJECT_MALFORMED: u8 = 0x01;
/// Message contents are invalid
pub const REJECT_INVALID: u8 = 0x10;
/// Message uses an obsolete version or feature
pub const REJECT_OBSOLETE: u8 = 0x11;
/// Message is a duplicate of one already seen
pub const REJECT_DUPLICATE: u8 = 0x12;
/// A block's transaction spends a consensus-frozen output. The node sends
/// `REJECT_INVALID` ("bad-txns-inputs-frozen") for a frozen input in a
/// transaction offered to its mempool.
pub const REJECT_SOFT_CONSENSUS_FREEZE: u8 = 0x13;
/// Transaction or message is non-standard
pub const REJECT_NONSTANDARD: u8 = 0x40;
/// Transaction output is below the dust threshold
pub const REJECT_DUST: u8 = 0x41;
/// Transaction fee is insufficient
pub const REJECT_INSUFFICIENT_FEE: u8 = 0x42;
/// Block conflicts with a hardcoded checkpoint
pub const REJECT_CHECKPOINT: u8 = 0x43;
/// A `getdata` for a block that the node could not serve because its send
/// queues are full. A node that receives this stops asking that peer for
/// blocks for a while.
pub const REJECT_TOOBUSY: u8 = 0x44;
/// An update to a non-final transaction came faster than the node's
/// replacement rate allows ("non-final-txn-replacement-rate")
pub const REJECT_RATE_EXCEEDED: u8 = 0x45;
/// A stream could not be set up (the node's `REJECT_STREAM_SETUP`, in
/// `net/net_types.h`). The node sends it, then disconnects, for a
/// `createstrm` that fails and for a `version` whose association ID is
/// malformed or does not match the one it sent.
pub const REJECT_STREAM_SETUP: u8 = 0x60;

/// Rejected message
#[derive(Default, PartialEq, Eq, Hash, Clone)]
pub struct Reject {
    /// Type of message rejected
    pub message: String,
    /// Error code
    pub code: u8,
    /// Reason for rejection
    pub reason: String,
    /// Optional extra data that may be present for some rejections
    ///
    /// Currently this is only a 32-byte hash of the block or transaction if
    /// applicable. It is empty for a `tx` or `block` reject the node sends
    /// for a message it could not parse.
    pub data: Vec<u8>,
}

impl Reject {
    /// Returns the transaction ID for this message
    pub fn txid(&self) -> Result<Hash256, ChainGangError> {
        if self.data.len() != 32 {
            return Err(ChainGangError::InvalidOperation(
                "No transaction hash".to_string(),
            ));
        }
        let mut txid = Hash256([0; 32]);
        txid.0.clone_from_slice(&self.data);
        Ok(txid)
    }
}

impl Serializable<Reject> for Reject {
    /// Reads a reject. For a `tx` or `block` reject, the 32-byte hash that
    /// follows the reason is optional: the node leaves it out when it rejects
    /// a message it cannot parse (#282). A hash cut short is an error.
    fn read(reader: &mut dyn Read) -> Result<Reject, ChainGangError> {
        let message_size = var_int::read(reader)?;
        let message_bytes = read_exact_vec(reader, message_size, "reject message")?;
        let message = String::from_utf8(message_bytes)?;
        let code = reader.read_u8()?;
        let reason_size = var_int::read(reader)?;
        let reason_bytes = read_exact_vec(reader, reason_size, "reject reason")?;
        let reason = String::from_utf8(reason_bytes)?;
        let mut data = vec![];
        if message == *"block" || message == *"tx" {
            reader.take(32).read_to_end(&mut data)?;
            if !data.is_empty() && data.len() != 32 {
                return Err(ChainGangError::BadData(format!(
                    "Reject hash of {} bytes, not 32",
                    data.len()
                )));
            }
        }
        Ok(Reject {
            message,
            code,
            reason,
            data,
        })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        var_int::write(self.message.len() as u64, writer)?;
        writer.write_all(self.message.as_bytes())?;
        writer.write_u8(self.code)?;
        var_int::write(self.reason.len() as u64, writer)?;
        writer.write_all(self.reason.as_bytes())?;
        writer.write_all(&self.data)?;
        Ok(())
    }
}

impl Payload<Reject> for Reject {
    fn size(&self) -> usize {
        var_int::size(self.message.len() as u64)
            + self.message.len()
            + 1
            + var_int::size(self.reason.len() as u64)
            + self.reason.len()
            + self.data.len()
    }
}

impl fmt::Debug for Reject {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut data_str = "".to_string();
        if self.message == *"block" || self.message == *"tx" {
            // The data comes from the peer, so it may be shorter than a hash
            let mut data = Cursor::new(&self.data);
            data_str = match Hash256::read(&mut data) {
                Ok(hash) => hash.encode(),
                Err(_) => hex::encode(&self.data),
            };
        }
        f.debug_struct("Reject")
            .field("message", &self.message)
            .field("code", &self.code)
            .field("reason", &self.reason)
            .field("data", &data_str)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::Message;
    use hex;
    use std::io::Cursor;

    #[test]
    fn txid() {
        let mut reject = Reject {
            data: vec![5; 32],
            ..Default::default()
        };
        assert!(reject.txid().is_ok());
        reject.data = vec![3; 33];
        assert!(reject.txid().is_err());
    }

    #[test]
    fn read_bytes() {
        let b = hex::decode("027478104f6d616e6461746f72792d7363726970742d7665726966792d666c61672d6661696c65642028536372697074206661696c656420616e204f505f455155414c564552494659206f7065726174696f6e292f174bfe9e5b6e32ef2fabd164df5469f44977d93e0625238465ded771083993".as_bytes()).unwrap();
        let m = Reject::read(&mut Cursor::new(&b)).unwrap();
        assert!(m.message == "tx");
        assert!(m.code == REJECT_INVALID);
        assert!(m.reason == "mandatory-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)");
        let data = "2f174bfe9e5b6e32ef2fabd164df5469f44977d93e0625238465ded771083993";
        assert!(m.data == hex::decode(data).unwrap());
    }

    #[test]
    fn debug_with_short_data_does_not_panic() {
        // A peer can send a tx or block reject whose data is shorter than a hash, and every
        // received message is logged with {:?}
        for message in ["tx", "block"] {
            let reject = Reject {
                message: message.to_string(),
                data: vec![1, 2, 3],
                ..Default::default()
            };
            assert!(format!("{reject:?}").contains(r#"data: "010203""#));
        }
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let p = Reject {
            message: "block".to_string(),
            code: REJECT_INVALID,
            reason: "Block too small".to_string(),
            data: vec![5; 32],
        };
        p.write(&mut v).unwrap();
        assert!(v.len() == p.size());
        assert!(Reject::read(&mut Cursor::new(&v)).unwrap() == p);
    }

    /// The reject the node sends for a message it cannot parse:
    /// `REJECT(strCommand, REJECT_MALFORMED, "error parsing message")`, with no
    /// hash even when the command is `tx` or `block` (`net_processing.cpp`,
    /// v1.2.3). chain-gang always read a hash for those, so it failed at the
    /// end of the payload and the peer loop disconnected (#282).
    #[test]
    fn tx_or_block_reject_without_a_hash() {
        for message in ["tx", "block"] {
            let reject = Reject {
                message: message.to_string(),
                code: REJECT_MALFORMED,
                reason: "error parsing message".to_string(),
                data: vec![],
            };
            let mut bytes = Vec::new();
            reject.write(&mut bytes).unwrap();
            let mut expected = vec![message.len() as u8];
            expected.extend(message.as_bytes());
            expected.push(REJECT_MALFORMED);
            expected.push(21);
            expected.extend(b"error parsing message");
            assert_eq!(bytes, expected);
            assert_eq!(Reject::read(&mut Cursor::new(&bytes)).unwrap(), reject);

            // The same through the message reader the peer loop uses.
            let magic = [0xe3, 0xe1, 0xf3, 0xe8];
            let mut framed = Vec::new();
            Message::Reject(reject.clone())
                .write(&mut framed, magic)
                .unwrap();
            match Message::read(&mut Cursor::new(&framed), magic).unwrap() {
                Message::Reject(read) => assert_eq!(read, reject),
                other => panic!("{message}: read {other:?}"),
            }
        }
    }

    /// Bytes after the hash are ignored, as they were before and as the node
    /// ignores them.
    #[test]
    fn bytes_after_the_hash_are_ignored() {
        let reject = Reject {
            message: "tx".to_string(),
            code: REJECT_INVALID,
            reason: "bad".to_string(),
            data: vec![7; 32],
        };
        let mut bytes = Vec::new();
        reject.write(&mut bytes).unwrap();
        bytes.push(0xff);
        assert_eq!(Reject::read(&mut Cursor::new(&bytes)).unwrap(), reject);
    }

    /// A hash cut short is still an error: the node never sends one.
    #[test]
    fn tx_reject_with_a_partial_hash_is_an_error() {
        let reject = Reject {
            message: "tx".to_string(),
            code: REJECT_INVALID,
            reason: "bad".to_string(),
            data: vec![7; 31],
        };
        let mut bytes = Vec::new();
        reject.write(&mut bytes).unwrap();
        assert!(Reject::read(&mut Cursor::new(&bytes)).is_err());
    }
}
