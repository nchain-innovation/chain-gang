use std::io;
use std::io::Read;

use crate::messages::Message;
use crate::util::ChainGangError;

/// Largest slice handed to a single socket `read`: POSIX `read` takes at most
/// `INT_MAX` bytes.
const MAX_BUFFER_SIZE_USIZE: usize = 2147483647;

/// Makes reading a P2P message all-or-nothing.
///
/// Every byte read since the last [`commit`](Self::commit) is kept. If a read
/// times out part-way through a message, [`rewind`](Self::rewind) replays
/// those bytes, so the message is parsed again from its first byte and
/// nothing already taken from the socket is lost.
///
/// Reads themselves behave like the inner reader's: a short read returns the
/// bytes that arrived. Callers such as `read_to_end` make many reads per
/// field, and an error from any of them must not cost the bytes the earlier
/// ones returned (#272). The journal holds only the current message, and it
/// grows with the bytes that arrive, not with a declared length (#164).
pub struct AtomicReader<'a> {
    /// Bytes read from `reader` since the last commit.
    journal: Vec<u8>,
    /// How much of `journal` has been handed out since the last commit or
    /// rewind.
    pos: usize,
    reader: &'a mut dyn Read,
}

impl<'a> AtomicReader<'a> {
    pub fn new(reader: &'a mut dyn Read) -> AtomicReader<'a> {
        AtomicReader {
            journal: Vec::new(),
            pos: 0,
            reader,
        }
    }

    /// Drops the bytes handed out so far: the message they belong to is done.
    /// Bytes already read but not yet handed out stay for the next message.
    pub fn commit(&mut self) {
        self.journal.drain(..self.pos);
        self.pos = 0;
    }

    /// Replays everything since the last commit on the following reads.
    pub fn rewind(&mut self) {
        self.pos = 0;
    }
}

impl Read for AtomicReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        // Replay journalled bytes first.
        let journalled = self.journal.len() - self.pos;
        if journalled > 0 {
            let n = journalled.min(out.len());
            out[..n].copy_from_slice(&self.journal[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        let want = out.len().min(MAX_BUFFER_SIZE_USIZE);
        let n = self.reader.read(&mut out[..want])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "Disconnected"));
        }
        self.journal.extend_from_slice(&out[..n]);
        self.pos += n;
        Ok(n)
    }
}

/// True for the errors a socket uses for "nothing yet, try again": TimedOut
/// or WouldBlock, depending on the platform.
fn is_timeout(e: &ChainGangError) -> bool {
    matches!(e, ChainGangError::IoError(e)
        if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock)
}

/// Reads the next whole message, or `Ok(None)` if the reader timed out first.
///
/// After a timeout, call again: the message is re-read from its first byte,
/// including the bytes that arrived before the timeout.
pub fn read_message(
    reader: &mut AtomicReader,
    magic: [u8; 4],
) -> Result<Option<Message>, ChainGangError> {
    match Message::read(reader, magic) {
        // A timeout in the payload. Only part of the message has arrived.
        Ok(Message::Partial(_)) => {
            reader.rewind();
            Ok(None)
        }
        Ok(message) => {
            reader.commit();
            Ok(Some(message))
        }
        Err(e) if is_timeout(&e) => {
            reader.rewind();
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::messages::{OutPoint, Ping, Tx, TxIn, TxOut};
    use crate::script::Script;
    use crate::util::Hash256;
    use std::io::Cursor;

    const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];

    #[test]
    fn reads_pass_through_and_are_replayed_after_rewind() {
        let data: Vec<u8> = (0..10).collect();
        let mut c = Cursor::new(&data);
        let mut r = AtomicReader::new(&mut c);
        let mut o = [0; 4];
        assert_eq!(r.read(&mut o).unwrap(), 4);
        assert_eq!(o, [0, 1, 2, 3]);
        r.rewind();
        let mut o = [0; 6];
        assert_eq!(r.read(&mut o).unwrap(), 4, "replay first");
        assert_eq!(o[..4], [0, 1, 2, 3]);
        assert_eq!(r.read(&mut o).unwrap(), 6);
        assert_eq!(o, [4, 5, 6, 7, 8, 9]);
        r.commit();
        assert!(r.journal.is_empty());
        r.rewind();
        let err = r.read(&mut o).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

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
    fn journal_is_emptied_after_each_message() {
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
            assert_eq!(reader.pos, 0);
            assert!(
                reader.journal.len() < 64,
                "only unread bytes may stay: {}",
                reader.journal.len()
            );
        }
    }
}
