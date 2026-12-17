use std::io;
use std::io::Read;

use crate::messages::{commands, is_extmsg, Message, MessageHeader, MAX_PAYLOAD_SIZE};
use crate::util::{ChainGangError, Serializable};
use log::{debug, warn};

/// Most bytes asked of the socket in one read.
const SCRATCH_LEN: usize = 64 * 1024;

/// Reads P2P messages all-or-nothing, keeping a message's bytes across
/// timeouts.
///
/// Bytes are appended to one buffer as they arrive. A timeout leaves them
/// there, and the next [`read_message`] carries on where it stopped, so
/// nothing already taken from the socket is lost (#272). Once the header has
/// been parsed it is set aside and the buffer holds only the payload, which is
/// handed to [`Message::from_payload`] without a copy. The buffer grows with
/// the bytes that arrive, never with a declared length (#164).
pub struct AtomicReader<'a> {
    /// The current message's header, once all of it has arrived.
    header: Option<MessageHeader>,
    /// The header's bytes until it is complete, then the payload's.
    buf: Vec<u8>,
    /// Each socket read lands here, and only the bytes that arrived are
    /// appended to `buf`.
    scratch: Box<[u8]>,
    reader: &'a mut dyn Read,
    /// Messages dropped in a row for a bad checksum
    bad_checksums: u32,
    /// Messages dropped for a bad checksum on this connection, in a row or not
    bad_checksums_total: u64,
    /// dsdetected messages dropped on this connection because they did not
    /// parse
    bad_dsdetected: u32,
}

impl<'a> AtomicReader<'a> {
    pub fn new(reader: &'a mut dyn Read) -> AtomicReader<'a> {
        AtomicReader {
            header: None,
            buf: Vec::new(),
            scratch: vec![0; SCRATCH_LEN].into_boxed_slice(),
            reader,
            bad_checksums: 0,
            bad_checksums_total: 0,
            bad_dsdetected: 0,
        }
    }

    /// Reads until `buf` holds `n` bytes, never past them.
    fn fill(&mut self, n: usize) -> io::Result<()> {
        while self.buf.len() < n {
            let want = (n - self.buf.len()).min(SCRATCH_LEN);
            match self.reader.read(&mut self.scratch[..want]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::NotConnected, "Disconnected")),
                Ok(k) => self.buf.extend_from_slice(&self.scratch[..k]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Reads the next message's header and payload, or `Ok(None)` if the
    /// reader timed out first. The payload is the buffer itself, handed over.
    fn read_frame(
        &mut self,
        magic: [u8; 4],
    ) -> Result<Option<(MessageHeader, Vec<u8>)>, ChainGangError> {
        if self.header.is_none() {
            if let Err(e) = self.fill(MessageHeader::SIZE) {
                return timeout_or_error(e);
            }
            // An extmsg header has 20 more bytes: its command and 64-bit size
            if is_extmsg(
                self.buf[4..16]
                    .try_into()
                    .expect("a header has a 12-byte command"),
            ) {
                if let Err(e) = self.fill(MessageHeader::EXTENDED_SIZE) {
                    return timeout_or_error(e);
                }
            }
            let header = MessageHeader::read(&mut &self.buf[..])?;
            header.validate(magic, MAX_PAYLOAD_SIZE)?;
            Message::check_payload_size(&header)?;
            self.buf.clear();
            self.header = Some(header);
        }
        let size = match &self.header {
            Some(h) => usize::try_from(h.payload_len()).map_err(|_| {
                ChainGangError::BadData(format!("Payload of {} bytes", h.payload_len()))
            })?,
            None => 0,
        };
        if let Err(e) = self.fill(size) {
            return timeout_or_error(e);
        }
        match self.header.take() {
            Some(header) => Ok(Some((header, std::mem::take(&mut self.buf)))),
            None => Ok(None),
        }
    }
}

/// A timeout means "nothing yet, try again": TimedOut or WouldBlock,
/// depending on the platform. Anything else ends the connection.
fn timeout_or_error<T>(e: io::Error) -> Result<Option<T>, ChainGangError> {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Ok(None),
        _ => Err(e.into()),
    }
}

/// Reads the next whole message, or `Ok(None)` if the reader timed out first
/// or the message was dropped for a bad checksum.
///
/// After `Ok(None)`, call again: reading resumes where it stopped, and the
/// bytes that arrived before a timeout are kept.
///
/// A message whose checksum is wrong is dropped and the connection kept, as
/// the node does (`net_processing.cpp`, `ProcessMessages`): its bytes have
/// all been read, so the stream is still in step. After
/// [`MAX_BAD_CHECKSUMS`] such messages in a row, an error is returned.
///
/// A `dsdetected` that does not parse is dropped too, and the connection
/// kept, as the node only scores the peer for it: nodes relay dsdetected
/// unasked. The [`MAX_BAD_DSDETECTED`]th on a connection is an error, as the
/// node bans the peer then. Any other error, such as another command's
/// payload that does not parse, is returned.
pub fn read_message(
    reader: &mut AtomicReader,
    magic: [u8; 4],
) -> Result<Option<Message>, ChainGangError> {
    match reader.read_frame(magic)? {
        Some((header, payload)) => {
            // read_frame has checked the payload's length
            if let Err(e) = header.verify_checksum(&payload) {
                reader.bad_checksums += 1;
                reader.bad_checksums_total += 1;
                drop_bad_checksum(
                    &header,
                    &e,
                    reader.bad_checksums,
                    reader.bad_checksums_total,
                )?;
                return Ok(None);
            }
            reader.bad_checksums = 0;
            match Message::parse_payload(&header, payload) {
                Err(e) if header.message_command() == commands::DSDETECTED => {
                    reader.bad_dsdetected += 1;
                    drop_bad_dsdetected(&e, reader.bad_dsdetected)?;
                    Ok(None)
                }
                parsed => parsed.map(Some),
            }
        }
        None => Ok(None),
    }
}

/// Most messages dropped in a row for a bad checksum before the peer is
/// treated as broken. The node scores a peer as misbehaving once more than
/// 100 bad checksums arrive less than 500 ms apart (`GetInvalidChecksumFreq`);
/// chain-gang keeps no ban score, so it ends the read instead.
pub(crate) const MAX_BAD_CHECKSUMS: u32 = 100;

/// The most `dsdetected` messages a connection may send that do not parse:
/// the node adds 10 misbehaviour points for each
/// (`ProcessDoubleSpendMessage`) and bans the peer at 100, its default
/// `-banscore`, so the tenth is an error.
pub(crate) const MAX_BAD_DSDETECTED: u32 = 10;

/// Logs a `dsdetected` dropped because it did not parse, the `count`th on
/// the connection: the first at warn and the rest at debug. Errors at the
/// [`MAX_BAD_DSDETECTED`]th.
fn drop_bad_dsdetected(e: &ChainGangError, count: u32) -> Result<(), ChainGangError> {
    if count >= MAX_BAD_DSDETECTED {
        return Err(ChainGangError::BadData(format!(
            "{count} dsdetected messages that do not parse: {e}"
        )));
    }
    if count == 1 {
        warn!(
            "Dropped a dsdetected message that does not parse: {e}. Any more are logged at debug."
        );
    } else {
        debug!("Dropped a dsdetected message that does not parse, {count} in all: {e}");
    }
    Ok(())
}

/// Logs a message dropped for a bad checksum, the `in_a_row`th in a row and
/// the `total`th on the connection. Only the connection's first is logged at
/// warn, and the rest at debug, so a peer cannot flood the log, even by
/// sending good messages in between. Errors once `in_a_row` is past
/// [`MAX_BAD_CHECKSUMS`].
pub(crate) fn drop_bad_checksum(
    header: &MessageHeader,
    e: &ChainGangError,
    in_a_row: u32,
    total: u64,
) -> Result<(), ChainGangError> {
    if in_a_row > MAX_BAD_CHECKSUMS {
        return Err(ChainGangError::BadData(format!(
            "{in_a_row} messages in a row with a bad checksum"
        )));
    }
    let command = command_name(header);
    match drop_log_level(total) {
        log::Level::Warn => {
            warn!("Dropped a {command} message: {e:?}. Any more are logged at debug.")
        }
        _ => debug!("Dropped a {command} message, {in_a_row} in a row and {total} in all: {e:?}"),
    }
    Ok(())
}

/// The level a connection's `total`th bad checksum is logged at: warn for
/// the first, and debug for the rest
fn drop_log_level(total: u64) -> log::Level {
    if total == 1 {
        log::Level::Warn
    } else {
        log::Level::Debug
    }
}

/// A header's command, for a log line. It comes from the peer, so anything
/// but printable ASCII is escaped.
pub(crate) fn command_name(header: &MessageHeader) -> String {
    let command = header.message_command();
    let end = command
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(command.len());
    command[..end].escape_ascii().to_string()
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::messages::{OutPoint, Ping, Tx, TxIn, TxOut};
    use crate::script::Script;
    use crate::util::Hash256;
    use std::io::Cursor;

    const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];

    /// Socket model: bytes arrive in installments, and a read with nothing
    /// buffered times out once before the next installment arrives. Reads
    /// return at most `max_read` bytes, as a socket returns what it has.
    struct Installments {
        data: Vec<u8>,
        pos: usize,
        arrived: usize,
        schedule: Vec<usize>,
        next: usize,
        max_read: usize,
    }

    impl Installments {
        fn new(data: Vec<u8>, schedule: Vec<usize>, max_read: usize) -> Self {
            Installments {
                data,
                pos: 0,
                arrived: 0,
                schedule,
                next: 0,
                max_read,
            }
        }
    }

    impl Read for Installments {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.pos < self.arrived {
                let n = out.len().min(self.arrived - self.pos).min(self.max_read);
                out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.next < self.schedule.len() {
                self.arrived = self.schedule[self.next];
                self.next += 1;
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "timeout"));
            }
            Ok(0)
        }
    }

    fn tx_with_script(script_len: usize) -> Tx {
        Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([1; 32]),
                    index: 0,
                },
                unlock_script: Script::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOut {
                satoshis: 0,
                lock_script: Script(vec![0x6a; script_len]),
            }],
            lock_time: 0,
        }
    }

    /// Reads every message off `wire`, as the peer loop does, and returns them.
    fn read_all(wire: Vec<u8>, schedule: Vec<usize>, max_read: usize) -> Vec<Message> {
        let mut sock = Installments::new(wire, schedule, max_read);
        let mut reader = AtomicReader::new(&mut sock);
        let mut messages = Vec::new();
        loop {
            match read_message(&mut reader, MAGIC) {
                Ok(Some(m)) => messages.push(m),
                Ok(None) => continue,
                Err(ChainGangError::IoError(e)) if e.kind() == io::ErrorKind::NotConnected => {
                    return messages
                }
                Err(e) => panic!("stream lost sync: {e:?}"),
            }
        }
    }

    /// The case from #272: a payload delivered in installments used to be
    /// lost, and the stream desynchronised.
    #[test]
    fn payload_split_across_reads_is_not_lost() {
        for script_len in [200usize, 5_000, 100_000, 1_000_000] {
            let tx = tx_with_script(script_len);
            let mut wire = Vec::new();
            Message::Tx(tx.clone()).write(&mut wire, MAGIC).unwrap();
            // A second message after it shows the stream stays in step.
            Message::Ping(Ping { nonce: 7 })
                .write(&mut wire, MAGIC)
                .unwrap();
            let total = wire.len();
            let first = total - 32;
            let h = 24;
            let segments: Vec<usize> = (1..)
                .map(|i| (i * 1460).min(total))
                .take_while(|&x| x < total)
                .chain([total])
                .collect();
            let cases: Vec<(&str, Vec<usize>)> = vec![
                ("all at once", vec![total]),
                ("inside the header", vec![10, total]),
                ("10 bytes into the payload", vec![h + 10, total]),
                (
                    "1,000 bytes into the payload",
                    vec![h + 1_000.min(first - h - 1), total],
                ),
                ("half way", vec![h + (first - h) / 2, total]),
                ("one byte short", vec![first - 1, total]),
                ("between the messages", vec![first, total]),
                ("1,460-byte segments", segments),
            ];
            for (label, schedule) in cases {
                // Tiny reads on the large messages only add run time.
                let reads: &[usize] = if script_len > 10_000 {
                    &[usize::MAX, 1460]
                } else {
                    &[usize::MAX, 1460, 7]
                };
                for &max_read in reads {
                    let got = read_all(wire.clone(), schedule.clone(), max_read);
                    let what =
                        format!("{script_len}-byte script, split {label}, reads of {max_read}");
                    assert_eq!(got.len(), 2, "{what}");
                    assert!(matches!(&got[0], Message::Tx(t) if *t == tx), "{what}");
                    assert!(
                        matches!(&got[1], Message::Ping(p) if p.nonce == 7),
                        "{what}"
                    );
                }
            }
        }
    }

    /// An extmsg header is 44 bytes: the reader must wait for all of them,
    /// wherever the bytes stop, and stay in step after the payload.
    #[test]
    fn an_extmsg_split_across_reads_is_read_whole() {
        use crate::messages::{ExtendedMessageHeader, MessageHeader};
        let tx = tx_with_script(3_000);
        let mut payload = Vec::new();
        tx.write(&mut payload).unwrap();
        let header = MessageHeader {
            magic: MAGIC,
            command: crate::messages::commands::EXTMSG,
            payload_size: u32::MAX,
            checksum: [0; 4],
            extended: Some(ExtendedMessageHeader {
                command: crate::messages::commands::TX,
                payload_size: payload.len() as u64,
            }),
        };
        let mut wire = Vec::new();
        header.write(&mut wire).unwrap();
        wire.extend(&payload);
        Message::Ping(Ping { nonce: 7 })
            .write(&mut wire, MAGIC)
            .unwrap();
        let total = wire.len();
        for split in [10, 24, 30, 43, 44, 45, 1_000, total - 33] {
            for max_read in [usize::MAX, 7] {
                let got = read_all(wire.clone(), vec![split, total], max_read);
                let what = format!("split at {split}, reads of {max_read}");
                assert_eq!(got.len(), 2, "{what}");
                assert!(matches!(&got[0], Message::Tx(t) if *t == tx), "{what}");
                assert!(
                    matches!(&got[1], Message::Ping(p) if p.nonce == 7),
                    "{what}"
                );
            }
        }
    }

    /// Over a real socket set up as the peer loop's is (blocking, no read
    /// timeout), a large message sent in pieces arrives in short reads. The
    /// old reader turned each short read into a timeout and lost the payload.
    #[test]
    fn large_message_over_a_blocking_socket() {
        use std::net::{TcpListener, TcpStream};
        use std::thread;
        use std::time::Duration;

        let tx = tx_with_script(500_000);
        let mut wire = Vec::new();
        Message::Tx(tx.clone()).write(&mut wire, MAGIC).unwrap();
        Message::Ping(Ping { nonce: 9 })
            .write(&mut wire, MAGIC)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let sender = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_nodelay(true).unwrap();
            for chunk in wire.chunks(64 * 1024) {
                std::io::Write::write_all(&mut sock, chunk).unwrap();
                thread::sleep(Duration::from_millis(5));
            }
        });

        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(None).unwrap();
        let mut reader = AtomicReader::new(&mut sock);
        let mut got = Vec::new();
        while got.len() < 2 {
            if let Some(m) = read_message(&mut reader, MAGIC).unwrap() {
                got.push(m);
            }
        }
        sender.join().unwrap();
        assert!(matches!(&got[0], Message::Tx(t) if *t == tx));
        assert!(matches!(&got[1], Message::Ping(p) if p.nonce == 9));
    }

    #[test]
    fn buffer_holds_only_the_current_message() {
        let mut wire = Vec::new();
        for nonce in 0..3 {
            Message::Ping(Ping { nonce })
                .write(&mut wire, MAGIC)
                .unwrap();
        }
        let mut c = Cursor::new(&wire);
        let mut reader = AtomicReader::new(&mut c);
        for nonce in 0..3 {
            let m = read_message(&mut reader, MAGIC).unwrap().unwrap();
            assert!(matches!(m, Message::Ping(p) if p.nonce == nonce));
            assert!(reader.header.is_none());
            assert!(reader.buf.is_empty());
        }
    }

    /// The payload is the reader's own buffer, handed over: the reader keeps
    /// no second copy while the message is parsed.
    #[test]
    fn payload_is_handed_over_not_copied() {
        let tx = tx_with_script(100_000);
        let mut wire = Vec::new();
        Message::Tx(tx).write(&mut wire, MAGIC).unwrap();
        let total = wire.len();
        let mut sock = Installments::new(wire, vec![total / 2, total], 1460);
        let mut reader = AtomicReader::new(&mut sock);
        let frame = loop {
            if let Some(frame) = reader.read_frame(MAGIC).unwrap() {
                break frame;
            }
        };
        assert_eq!(frame.1.len(), total - MessageHeader::SIZE);
        assert_eq!(reader.buf.capacity(), 0, "the reader kept its buffer");
    }

    /// A header may declare a payload of up to 4 GB for a block. The buffer
    /// must grow with the bytes that arrive, not with that (#164).
    #[test]
    fn declared_size_does_not_size_the_buffer() {
        let header = MessageHeader {
            magic: MAGIC,
            command: crate::messages::commands::BLOCK,
            payload_size: u32::MAX,
            checksum: [0; 4],
            extended: None,
        };
        let mut wire = Vec::new();
        header.write(&mut wire).unwrap();
        wire.extend_from_slice(&[0; 1000]);
        let arrived = wire.len();
        let mut sock = Installments::new(wire, vec![arrived], usize::MAX);
        let mut reader = AtomicReader::new(&mut sock);
        // The installment arrives, then the stream ends.
        let mut result = Ok(None);
        for _ in 0..10 {
            result = reader.read_frame(MAGIC);
            if !matches!(result, Ok(None)) {
                break;
            }
            assert!(
                reader.buf.capacity() < 64 * 1024,
                "{}",
                reader.buf.capacity()
            );
        }
        assert_eq!(reader.buf.len(), 1000);
        assert!(
            reader.buf.capacity() < 64 * 1024,
            "{}",
            reader.buf.capacity()
        );
        assert!(result.is_err(), "the stream ended part-way through");
    }

    /// The header of a message with no payload bytes behind it.
    fn header_only(command: [u8; 12], magic: [u8; 4], payload_size: u32) -> Vec<u8> {
        let header = MessageHeader {
            magic,
            command,
            payload_size,
            checksum: [0; 4],
            extended: None,
        };
        let mut wire = Vec::new();
        header.write(&mut wire).unwrap();
        wire
    }

    /// The first thing `read_message` returns other than a timeout.
    fn first_result(wire: Vec<u8>) -> Result<Option<Message>, ChainGangError> {
        let n = wire.len();
        let mut sock = Installments::new(wire, vec![n], usize::MAX);
        let mut reader = AtomicReader::new(&mut sock);
        loop {
            match read_message(&mut reader, MAGIC) {
                Ok(None) => continue,
                other => return other,
            }
        }
    }

    /// A message with a bad checksum is dropped and the next one read: the
    /// node drops the message and keeps the connection (#316). Before, the
    /// error ended the connection.
    #[test]
    fn a_bad_checksum_drops_the_message_not_the_connection() {
        let mut wire = Vec::new();
        Message::Ping(Ping { nonce: 1 })
            .write(&mut wire, MAGIC)
            .unwrap();
        // The checksum is the header's last 4 bytes
        wire[MessageHeader::SIZE - 1] ^= 1;
        // An empty payload's checksum is checked too
        wire.extend(header_only(crate::messages::commands::VERACK, MAGIC, 0));
        Message::Ping(Ping { nonce: 2 })
            .write(&mut wire, MAGIC)
            .unwrap();
        match first_result(wire) {
            Ok(Some(Message::Ping(p))) => assert_eq!(p.nonce, 2),
            other => panic!("expected the second ping, got {other:?}"),
        }
    }

    /// The node's `GetInvalidChecksumFreq()` default, as a literal so that a
    /// change to the constant is not followed by the tests built from it
    #[test]
    fn max_bad_checksums_is_100() {
        assert_eq!(MAX_BAD_CHECKSUMS, 100);
    }

    /// A bad checksum's run ends the read past MAX_BAD_CHECKSUMS in a row,
    /// and a good message in between starts the count again.
    #[test]
    fn too_many_bad_checksums_in_a_row_end_the_read() {
        fn bad_ping(wire: &mut Vec<u8>) {
            let start = wire.len();
            Message::Ping(Ping { nonce: 1 }).write(wire, MAGIC).unwrap();
            wire[start + MessageHeader::SIZE - 1] ^= 1;
        }
        fn good_ping(wire: &mut Vec<u8>) {
            Message::Ping(Ping { nonce: 2 }).write(wire, MAGIC).unwrap();
        }
        // Up to the limit, then a good message: read
        let mut wire = Vec::new();
        for _ in 0..MAX_BAD_CHECKSUMS {
            bad_ping(&mut wire);
        }
        good_ping(&mut wire);
        assert!(matches!(first_result(wire), Ok(Some(Message::Ping(p))) if p.nonce == 2));
        // One past the limit: an error
        let mut wire = Vec::new();
        for _ in 0..=MAX_BAD_CHECKSUMS {
            bad_ping(&mut wire);
        }
        good_ping(&mut wire);
        match first_result(wire) {
            Err(ChainGangError::BadData(m)) => assert!(m.contains("in a row"), "{m}"),
            other => panic!("expected an error, got {other:?}"),
        }
        // A good message in between resets the count
        let mut wire = Vec::new();
        for _ in 0..MAX_BAD_CHECKSUMS {
            bad_ping(&mut wire);
        }
        good_ping(&mut wire);
        for _ in 0..MAX_BAD_CHECKSUMS {
            bad_ping(&mut wire);
        }
        good_ping(&mut wire);
        let n = wire.len();
        let mut sock = Installments::new(wire, vec![n], usize::MAX);
        let mut reader = AtomicReader::new(&mut sock);
        let mut pings = 0;
        while pings < 2 {
            if let Some(m) = read_message(&mut reader, MAGIC).unwrap() {
                assert!(matches!(m, Message::Ping(p) if p.nonce == 2));
                pings += 1;
            }
        }
    }

    /// A dsdetected with a good checksum that does not parse: version 1,
    /// no blocks
    fn bad_dsdetected(wire: &mut Vec<u8>) {
        let payload = [1u8, 0, 0];
        let h = crate::util::sha256d(&payload);
        MessageHeader {
            magic: MAGIC,
            command: commands::DSDETECTED,
            payload_size: payload.len() as u32,
            checksum: h.0[..4].try_into().unwrap(),
            extended: None,
        }
        .write(wire)
        .unwrap();
        wire.extend(payload);
    }

    /// The node adds 10 points for each bad dsdetected and bans at 100
    #[test]
    fn the_tenth_bad_dsdetected_is_the_limit() {
        assert_eq!(MAX_BAD_DSDETECTED, 10);
    }

    /// Nodes relay dsdetected unasked and only score a bad one, so one that
    /// does not parse is dropped and the connection kept, up to the tenth,
    /// at which the node bans the peer (#339 review)
    #[test]
    fn a_dsdetected_that_does_not_parse_is_dropped() {
        // Up to the limit, among good messages: dropped
        let mut wire = Vec::new();
        for _ in 1..MAX_BAD_DSDETECTED {
            bad_dsdetected(&mut wire);
            Message::Ping(Ping { nonce: 2 })
                .write(&mut wire, MAGIC)
                .unwrap();
        }
        let n = wire.len();
        let mut sock = Installments::new(wire, vec![n], usize::MAX);
        let mut reader = AtomicReader::new(&mut sock);
        let mut pings = 0;
        while pings < MAX_BAD_DSDETECTED - 1 {
            if let Some(m) = read_message(&mut reader, MAGIC).unwrap() {
                assert!(matches!(m, Message::Ping(p) if p.nonce == 2));
                pings += 1;
            }
        }
        assert_eq!(reader.bad_dsdetected, MAX_BAD_DSDETECTED - 1);
        // The tenth, even with good messages between: an error
        let mut wire = Vec::new();
        for _ in 0..MAX_BAD_DSDETECTED {
            bad_dsdetected(&mut wire);
            Message::Ping(Ping { nonce: 2 })
                .write(&mut wire, MAGIC)
                .unwrap();
        }
        let n = wire.len();
        let mut sock = Installments::new(wire, vec![n], usize::MAX);
        let mut reader = AtomicReader::new(&mut sock);
        let err = loop {
            match read_message(&mut reader, MAGIC) {
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        assert!(
            matches!(&err, ChainGangError::BadData(m) if m.contains("dsdetected")),
            "{err:?}"
        );
        assert_eq!(reader.bad_dsdetected, MAX_BAD_DSDETECTED);
        // Another command that does not parse is still an error at once
        let mut wire = Vec::new();
        let payload = [1u8];
        let h = crate::util::sha256d(&payload);
        MessageHeader {
            magic: MAGIC,
            command: crate::messages::commands::PING,
            payload_size: 1,
            checksum: h.0[..4].try_into().unwrap(),
            extended: None,
        }
        .write(&mut wire)
        .unwrap();
        wire.extend(payload);
        // Followed by a good one, which must not be reached
        Message::Ping(Ping { nonce: 2 })
            .write(&mut wire, MAGIC)
            .unwrap();
        let r = first_result(wire);
        assert!(r.is_err(), "{r:?}");
    }

    /// Only a connection's first bad checksum is logged at warn, even when
    /// good messages come between them, so a peer that alternates good and
    /// bad messages cannot flood the log (#333 review)
    #[test]
    fn only_the_first_bad_checksum_is_a_warning() {
        let mut wire = Vec::new();
        for _ in 0..5 {
            let start = wire.len();
            Message::Ping(Ping { nonce: 1 })
                .write(&mut wire, MAGIC)
                .unwrap();
            wire[start + MessageHeader::SIZE - 1] ^= 1;
            Message::Ping(Ping { nonce: 2 })
                .write(&mut wire, MAGIC)
                .unwrap();
        }
        let n = wire.len();
        let mut sock = Installments::new(wire, vec![n], usize::MAX);
        let mut reader = AtomicReader::new(&mut sock);
        let mut pings = 0;
        while pings < 5 {
            if read_message(&mut reader, MAGIC).unwrap().is_some() {
                pings += 1;
                // The run starts again after each good message
                assert_eq!(reader.bad_checksums, 0);
            }
        }
        // But the connection's count does not
        assert_eq!(reader.bad_checksums_total, 5);
        assert_eq!(drop_log_level(1), log::Level::Warn);
        for total in [2, 3, 5, 1_000] {
            assert_eq!(drop_log_level(total), log::Level::Debug);
        }
    }

    /// A peer's command is escaped before it is logged
    #[test]
    fn a_logged_command_is_escaped() {
        let header = MessageHeader {
            magic: MAGIC,
            command: *b"a\nb\x1b[0m\0\0\0\0\0",
            payload_size: 0,
            checksum: [0; 4],
            extended: None,
        };
        assert_eq!(command_name(&header), "a\\nb\\x1b[0m");
    }

    /// A payload that does not parse still ends the read with an error
    #[test]
    fn a_payload_that_does_not_parse_is_an_error() {
        // A ping's payload is 8 bytes
        let payload = [0u8; 4];
        let header = MessageHeader {
            magic: MAGIC,
            command: crate::messages::commands::PING,
            payload_size: 4,
            checksum: crate::util::sha256d(&payload).0[..4].try_into().unwrap(),
            extended: None,
        };
        let mut wire = Vec::new();
        header.write(&mut wire).unwrap();
        wire.extend_from_slice(&payload);
        assert!(first_result(wire).is_err());
    }

    #[test]
    fn bad_magic_is_rejected_from_the_header_alone() {
        let wire = header_only(crate::messages::commands::PING, [0; 4], 8);
        match first_result(wire) {
            Err(ChainGangError::BadData(m)) => assert!(m.contains("magic"), "{m}"),
            other => panic!("expected Bad magic, got {other:?}"),
        }
    }

    #[test]
    fn oversize_payload_is_rejected_from_the_header_alone() {
        let size = MAX_PAYLOAD_SIZE + 1;
        let wire = header_only(crate::messages::commands::PING, MAGIC, size);
        match first_result(wire) {
            Err(ChainGangError::BadData(m)) => assert!(m.contains("size"), "{m}"),
            other => panic!("expected Bad size, got {other:?}"),
        }
    }

    #[test]
    fn a_payload_on_a_payloadless_command_is_rejected_from_the_header_alone() {
        let wire = header_only(crate::messages::commands::VERACK, MAGIC, 5);
        match first_result(wire) {
            Err(ChainGangError::BadData(m)) => assert!(m.contains("Bad payload"), "{m}"),
            other => panic!("expected Bad payload, got {other:?}"),
        }
    }
}
