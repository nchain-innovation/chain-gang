use crate::messages::{
    commands, Message, MessageHeader, Ping, Version, MAX_PAYLOAD_SIZE, NODE_BITCOIN_CASH,
    NODE_NETWORK,
};
use crate::network::Network;
use crate::peer::atomic_reader::{read_message, AtomicReader};
use crate::util::rx::{Observable, Observer, Single, Subject};
use crate::util::{secs_since, ChainGangError, Serializable};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

/// Default time to wait for the initial TCP connection.
/// Override at runtime with env var `CHAIN_GANG_CONNECT_TIMEOUT_SECS`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default time to wait for handshake messages before failing to connect.
/// Override at runtime with env var `CHAIN_GANG_HANDSHAKE_READ_TIMEOUT_SECS`.
const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(3);

/// Read a `Duration` (whole seconds) from `env_var`, falling back to `default`
/// when the var is unset or not a positive integer. Lets operators tune the
/// handshake timeouts without a rebuild; with no env vars set, behaviour is
/// unchanged.
fn duration_from_env_secs(env_var: &str, default: Duration) -> Duration {
    std::env::var(env_var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(default)
}

/// Event emitted when a connection is established with the peer
#[derive(Clone, Debug)]
pub struct PeerConnected {
    /// The peer that connected
    pub peer: Arc<Peer>,
}

/// Event emitted when the connection with the peer is terminated
#[derive(Clone, Debug)]
pub struct PeerDisconnected {
    /// The peer that disconnected
    pub peer: Arc<Peer>,
}

/// Event emitted when the peer receives a network message
#[derive(Clone, Debug)]
pub struct PeerMessage {
    /// The peer that received the message
    pub peer: Arc<Peer>,
    /// The network message received
    pub message: Message,
}

/// Filters peers based on their version information before connecting
pub trait PeerFilter: Send + Sync {
    /// Returns true if a peer advertising the given `Version` may be connected to
    fn connectable(&self, _: &Version) -> bool;
}

/// Filters out all peers except for Bitcoin SV full nodes
#[derive(Clone, Default, Debug)]
pub struct SVPeerFilter {
    /// Minimum starting chain height a peer must advertise to be connectable
    pub min_start_height: i32,
}

impl SVPeerFilter {
    /// Creates a new SV filter that requires a minimum starting chain height
    pub fn new(min_start_height: i32) -> Arc<SVPeerFilter> {
        Arc::new(SVPeerFilter { min_start_height })
    }
}

impl PeerFilter for SVPeerFilter {
    fn connectable(&self, version: &Version) -> bool {
        version.user_agent.contains("Bitcoin SV")
            && version.start_height >= self.min_start_height
            && version.services & (NODE_BITCOIN_CASH | NODE_NETWORK) != 0
    }
}

/// The PeerNodeFilter ensures that Peer only connects to nodes that meet the required criteria
/// Based on: start_height, user_agent string, services provided by the Peer
/// Not these fields are optional, so if not provided are ignored
#[derive(Default)]
pub struct PeerNodeFilter {
    /// Minimum starting chain height required, if set
    pub start_height: Option<i32>,
    /// Substring the peer's user agent must contain, if set
    pub user_agent: Option<String>,
    /// Service bits the peer must provide, if set
    pub services: Option<u64>,
}

impl PeerFilter for PeerNodeFilter {
    /// Return true if we can connect to this Peer, based on the contents of Version
    fn connectable(&self, version: &Version) -> bool {
        self.user_agent
            .as_ref()
            .is_none_or(|user_agent| version.user_agent.contains(user_agent))
            && self
                .start_height
                .is_none_or(|start_height| version.start_height >= start_height)
            && self
                .services
                .is_none_or(|services| version.services & services != 0)
    }
}

/// Identifier unique to one `Peer` for the lifetime of this process.
///
/// Ids are handed out in creation order and are never reused, so two live peers
/// never compare equal. They carry no meaning beyond identity and are not stable
/// across runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(u64);

impl PeerId {
    /// Returns an id distinct from every other `PeerId` created in this process.
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        PeerId(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl Default for PeerId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Node on the network to send and receive messages
///
/// It will setup a connection, respond to pings, and store basic properties about the connection,
/// but any real logic to process messages will be handled outside. Network messages received will
/// be published to an observable on the peer's receiver thread. Messages may be sent via send()
/// from any thread. Once shutdown, the Peer may no longer be used.
pub struct Peer {
    /// Unique id for this connection
    pub id: PeerId,
    /// IP address
    pub ip: IpAddr,
    /// Port
    pub port: u16,
    /// Network
    pub network: Network,

    pub(crate) connected_event: Single<PeerConnected>,
    pub(crate) disconnected_event: Single<PeerDisconnected>,
    pub(crate) messages: Subject<PeerMessage>,

    tcp_writer: Mutex<Option<TcpStream>>,

    connected: AtomicBool,
    time_delta: Mutex<i64>,
    minfee: Mutex<u64>,
    sendheaders: AtomicBool,
    sendcmpct: AtomicBool,
    sendcmpct_announce: AtomicBool,
    version: Mutex<Option<Version>>,

    /// Weak reference to self so we can pass ourselves in emitted events. This is a
    /// bit ugly, but we hopefully can able to remove it once arbitrary self types goes in.
    weak_self: Mutex<Option<Weak<Peer>>>,
}

impl Peer {
    /// Creates a new peer and begins connecting
    pub fn connect(
        ip: IpAddr,
        port: u16,
        network: Network,
        version: Version,
        filter: Arc<dyn PeerFilter>,
    ) -> Arc<Peer> {
        let peer = Arc::new(Peer {
            id: PeerId::new(),
            ip,
            port,
            network,
            connected_event: Single::new(),
            disconnected_event: Single::new(),
            messages: Subject::new(),
            tcp_writer: Mutex::new(None),
            connected: AtomicBool::new(false),
            time_delta: Mutex::new(0),
            minfee: Mutex::new(0),
            sendheaders: AtomicBool::new(false),
            sendcmpct: AtomicBool::new(false),
            sendcmpct_announce: AtomicBool::new(false),
            version: Mutex::new(None),
            weak_self: Mutex::new(None),
        });

        *peer.weak_self.lock().unwrap() = Some(Arc::downgrade(&peer));

        Peer::connect_internal(&peer, version, filter);

        peer
    }

    /// Sends a message to the peer
    ///
    /// A message that [`Message::write`] refuses before writing anything (for
    /// example a payload over its command's limit) returns the error and
    /// leaves the peer connected. An error from the stream itself
    /// disconnects the peer.
    pub fn send(&self, message: &Message) -> Result<(), ChainGangError> {
        if !self.connected.load(Ordering::Relaxed) {
            return Err(ChainGangError::IllegalState("Not connected".to_string()));
        }

        let mut io_error: Option<io::Error> = None;
        {
            let mut tcp_writer = self.tcp_writer.lock().unwrap();
            let mut tcp_writer = match tcp_writer.as_mut() {
                Some(tcp_writer) => tcp_writer,
                None => return Err(ChainGangError::IllegalState("No tcp stream".to_string())),
            };

            debug!("{self:?} Write {message:#?}");

            let mut stream = Touched {
                inner: &mut tcp_writer,
                touched: false,
            };
            if let Err(e) = message.write(&mut stream, self.network.magic()) {
                if !stream.touched {
                    // Refused before any byte reached the stream: the
                    // connection is unaffected.
                    return Err(ChainGangError::IoError(e));
                }
                io_error = Some(e);
            } else if let Err(e) = tcp_writer.flush() {
                io_error = Some(e);
            }
        }

        match io_error {
            Some(e) => {
                self.disconnect();
                Err(ChainGangError::IoError(e))
            }
            None => Ok(()),
        }
    }

    /// Disconects and disables the peer
    pub fn disconnect(&self) {
        self.connected.swap(false, Ordering::Relaxed);

        info!("{self:?} Disconnecting");

        let mut tcp_stream = self.tcp_writer.lock().unwrap();
        if let Some(tcp_stream) = tcp_stream.as_mut() {
            if let Err(e) = tcp_stream.shutdown(Shutdown::Both) {
                warn!("{self:?} Problem shutting down tcp stream: {e:?}");
            }
        }

        if let Some(peer) = self.strong_self() {
            self.disconnected_event.next(&PeerDisconnected { peer });
        }
    }

    /// Returns a Single that emits a message when connected
    pub fn connected_event(&self) -> &impl Observable<PeerConnected> {
        &self.connected_event
    }

    /// Returns a Single that emits a message when connected
    pub fn disconnected_event(&self) -> &impl Observable<PeerDisconnected> {
        &self.disconnected_event
    }

    /// Returns an Observable that emits network messages
    pub fn messages(&self) -> &impl Observable<PeerMessage> {
        &self.messages
    }

    /// Returns whether the peer is connected
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// Returns the time difference in seconds between our time and theirs, which is valid after connecting
    pub fn time_delta(&self) -> i64 {
        *self.time_delta.lock().unwrap()
    }

    /// Returns the minimum fee this peer accepts in sats/1000bytes
    pub fn minfee(&self) -> u64 {
        *self.minfee.lock().unwrap()
    }

    /// Returns whether this peer may announce new blocks with headers instead of inv
    pub fn sendheaders(&self) -> bool {
        self.sendheaders.load(Ordering::Relaxed)
    }

    /// Returns whether the peer supports version 1 compact blocks: whether
    /// it has sent a version 1 `sendcmpct`, whether or not it asked for
    /// announcements by `cmpctblock`. As in the node, this stays true once
    /// set. A BSV node sends one after the handshake.
    pub fn sendcmpct(&self) -> bool {
        self.sendcmpct.load(Ordering::Relaxed)
    }

    /// Returns whether the peer wants new blocks announced with `cmpctblock`,
    /// from its latest version 1 `sendcmpct`. A BSV node does not.
    pub fn sendcmpct_announce(&self) -> bool {
        self.sendcmpct_announce.load(Ordering::Relaxed)
    }

    /// Gets the version message received during the handshake
    pub fn version(&self) -> Result<Version, ChainGangError> {
        match &*self.version.lock().unwrap() {
            Some(ref version) => Ok(version.clone()),
            None => Err(ChainGangError::IllegalState("Not connected".to_string())),
        }
    }

    fn connect_internal(peer: &Arc<Peer>, version: Version, filter: Arc<dyn PeerFilter>) {
        info!("{:?} Connecting to {:?}:{}", peer, peer.ip, peer.port);

        let tpeer = peer.clone();

        thread::spawn(move || {
            let mut tcp_reader = match tpeer.handshake(version, filter) {
                Ok(tcp_stream) => tcp_stream,
                Err(e) => {
                    error!("Failed to complete handshake: {e:?}");
                    tpeer.disconnect();
                    return;
                }
            };

            // The peer is considered connected and may be written to now
            info!("{:?} Connected to {:?}:{}", tpeer, tpeer.ip, tpeer.port);
            tpeer.connected.store(true, Ordering::Relaxed);
            tpeer.connected_event.next(&PeerConnected {
                peer: tpeer.clone(),
            });

            let magic = tpeer.network.magic();

            // Message reads over TCP must be all-or-nothing: after a timeout,
            // the reader keeps the message's bytes so far and carries on (#272).
            let mut tcp_reader = AtomicReader::new(&mut tcp_reader);

            loop {
                let message = read_message(&mut tcp_reader, magic);

                // Always check the connected flag right after the blocking read so we exit right away,
                // and also so that we don't mistake errors with the stream shutting down
                if !tpeer.connected.load(Ordering::Relaxed) {
                    return;
                }

                match message {
                    // Timed out part-way through; try again later.
                    Ok(None) => continue,
                    Ok(Some(message)) => {
                        debug!("{tpeer:?} Read {message:#?}");

                        if let Err(e) = tpeer.handle_message(&message) {
                            error!("{tpeer:?} Error handling message: {e:?}");
                            tpeer.disconnect();
                            return;
                        }

                        tpeer.messages.next(&PeerMessage {
                            peer: tpeer.clone(),
                            message,
                        });
                    }
                    Err(e) => {
                        error!("{tpeer:?} Error reading message {e:?}");
                        tpeer.disconnect();
                        return;
                    }
                }
            }
        });
    }

    fn handshake(
        self: &Peer,
        version: Version,
        filter: Arc<dyn PeerFilter>,
    ) -> Result<TcpStream, ChainGangError> {
        // Connect over TCP
        let tcp_addr = SocketAddr::new(self.ip, self.port);
        let connect_timeout =
            duration_from_env_secs("CHAIN_GANG_CONNECT_TIMEOUT_SECS", CONNECT_TIMEOUT);
        let handshake_read_timeout = duration_from_env_secs(
            "CHAIN_GANG_HANDSHAKE_READ_TIMEOUT_SECS",
            HANDSHAKE_READ_TIMEOUT,
        );
        let mut tcp_stream = TcpStream::connect_timeout(&tcp_addr, connect_timeout)?;
        tcp_stream.set_nodelay(true)?; // Disable buffering
        tcp_stream.set_read_timeout(Some(handshake_read_timeout))?;
        tcp_stream.set_nonblocking(false)?;

        // Write our version
        let our_version = Message::Version(version);
        debug!("{self:?} Write {our_version:#?}");
        let magic = self.network.magic();
        our_version.write(&mut tcp_stream, magic)?;

        // Read their version
        let msg = read_handshake_message(&mut tcp_stream, magic, commands::VERSION, "version")?;
        debug!("{self:?} Read {msg:#?}");
        let their_version = match msg {
            Message::Version(version) => version,
            _ => return Err(ChainGangError::BadData("Unexpected command".to_string())),
        };

        if !filter.connectable(&their_version) {
            return Err(ChainGangError::IllegalState(
                "Peer filtered out".to_string(),
            ));
        }

        let now = secs_since(UNIX_EPOCH) as i64;
        *self.time_delta.lock().unwrap() = now - their_version.timestamp;
        *self.version.lock().unwrap() = Some(their_version);

        // Read their verack
        let their_verack =
            read_handshake_message(&mut tcp_stream, magic, commands::VERACK, "verack")?;
        debug!("{self:?} Read {their_verack:#?}");
        match their_verack {
            Message::Verack => {}
            _ => return Err(ChainGangError::BadData("Unexpected command".to_string())),
        };

        // Write our verack
        debug!("{:?} Write {:#?}", self, Message::Verack);
        Message::Verack.write(&mut tcp_stream, magic)?;

        // Write a ping message because this seems to help with connection weirdness
        // https://bitcoin.stackexchange.com/questions/49487/getaddr-not-returning-connected-node-addresses
        let ping = Message::Ping(Ping {
            nonce: secs_since(UNIX_EPOCH) as u64,
        });
        debug!("{self:?} Write {ping:#?}");
        ping.write(&mut tcp_stream, magic)?;

        // After handshake, clone TCP stream and save the write version
        *self.tcp_writer.lock().unwrap() = Some(tcp_stream.try_clone()?);

        // We don't need a timeout for the read. The peer will shutdown just fine.
        // The read timeout doesn't work reliably across platforms anyway.
        tcp_stream.set_read_timeout(None)?;

        Ok(tcp_stream)
    }

    fn handle_message(&self, message: &Message) -> Result<(), ChainGangError> {
        // A subset of messages are handled directly by the peer
        match message {
            Message::FeeFilter(feefilter) => {
                *self.minfee.lock().unwrap() = feefilter.minfee;
            }
            Message::Ping(ping) => {
                let pong = Message::Pong(ping.clone());
                self.send(&pong)?;
            }
            Message::SendHeaders => {
                self.sendheaders.store(true, Ordering::Relaxed);
            }
            // As the node's ProcessSendCompactMessage: only version 1 counts
            Message::SendCmpct(sendcmpct) if sendcmpct.supports_version_1() => {
                self.sendcmpct.store(true, Ordering::Relaxed);
                self.sendcmpct_announce
                    .store(sendcmpct.announce(), Ordering::Relaxed);
            }
            _ => {}
        }
        Ok(())
    }

    fn strong_self(&self) -> Option<Arc<Peer>> {
        match &*self.weak_self.lock().unwrap() {
            Some(ref weak_peer) => weak_peer.upgrade(),
            None => None,
        }
    }
}

/// A writer that records whether anything was written to `inner`
struct Touched<'a, W: Write> {
    inner: &'a mut W,
    touched: bool,
}

impl<W: Write> Write for Touched<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.touched = true;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.touched = true;
        self.inner.flush()
    }
}

impl PartialEq for Peer {
    fn eq(&self, other: &Peer) -> bool {
        self.id == other.id
    }
}

impl Eq for Peer {}

impl Hash for Peer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state)
    }
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&format!("[Peer {}]", self.id))
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.disconnect();
    }
}

/// Reads the handshake message `expected`, named `what` in errors.
///
/// The socket has a read timeout during the handshake. `Message::read` turns a
/// timeout part-way through a payload into `Message::Partial`, which the
/// handshake used to report as "Unexpected command"; this reports it as the
/// timeout it is, whether it comes in the header or the payload. Another
/// command is rejected by name, before its payload is read.
fn read_handshake_message(
    reader: &mut dyn Read,
    magic: [u8; 4],
    expected: [u8; 12],
    what: &str,
) -> Result<Message, ChainGangError> {
    let header = name_timeout(MessageHeader::read(reader), || {
        format!("Timed out waiting for the peer's {what} message")
    })?;
    header.validate(magic, MAX_PAYLOAD_SIZE)?;
    if header.command != expected {
        let got = String::from_utf8_lossy(&header.command);
        return Err(ChainGangError::BadData(format!(
            "Expected {what} during the handshake, got {:?}",
            got.trim_end_matches('\0')
        )));
    }
    name_timeout(Message::read_partial(reader, &header), || {
        format!("Timed out part-way through the peer's {what} message")
    })
}

/// Replaces a socket timeout (TimedOut or WouldBlock, depending on the
/// platform) with a `TimedOut` error that says what was being read.
fn name_timeout<T>(
    result: Result<T, ChainGangError>,
    msg: impl FnOnce() -> String,
) -> Result<T, ChainGangError> {
    match result {
        Err(ChainGangError::IoError(e))
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            Err(ChainGangError::IoError(io::Error::new(
                io::ErrorKind::TimedOut,
                msg(),
            )))
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn peer_ids_are_unique_and_ordered() {
        let ids: Vec<PeerId> = (0..1000).map(|_| PeerId::new()).collect();
        assert_eq!(ids.iter().copied().collect::<HashSet<_>>().len(), ids.len());
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
    }

    const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];

    /// Hands out `data` up to `stall_at`, then times out as a socket with a
    /// read timeout does.
    struct Stalls {
        data: Vec<u8>,
        pos: usize,
        stall_at: usize,
    }

    impl Read for Stalls {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.stall_at {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "timeout"));
            }
            let n = out.len().min(self.stall_at - self.pos);
            out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn wire(message: Message) -> Vec<u8> {
        let mut v = Vec::new();
        message.write(&mut v, MAGIC).unwrap();
        v
    }

    fn read(
        data: Vec<u8>,
        stall_at: usize,
        expected: [u8; 12],
        what: &str,
    ) -> Result<Message, ChainGangError> {
        let mut r = Stalls {
            data,
            pos: 0,
            stall_at,
        };
        read_handshake_message(&mut r, MAGIC, expected, what)
    }

    /// A peer that was never connected, to feed messages to
    fn unconnected() -> Peer {
        Peer {
            id: PeerId::new(),
            ip: IpAddr::from([127, 0, 0, 1]),
            port: 0,
            network: Network::BSV_Regtest,
            connected_event: Single::new(),
            disconnected_event: Single::new(),
            messages: Subject::new(),
            tcp_writer: Mutex::new(None),
            connected: AtomicBool::new(false),
            time_delta: Mutex::new(0),
            minfee: Mutex::new(0),
            sendheaders: AtomicBool::new(false),
            sendcmpct: AtomicBool::new(false),
            sendcmpct_announce: AtomicBool::new(false),
            version: Mutex::new(None),
            weak_self: Mutex::new(None),
        }
    }

    /// As the node's ProcessSendCompactMessage: a version 1 sendcmpct marks
    /// compact blocks supported for good, and sets announcement by its own
    /// flag; other versions are ignored (#315)
    #[test]
    fn sendcmpct_is_read_as_the_node_reads_it() {
        use crate::messages::SendCmpct;
        let send = |peer: &Peer, enable, version| {
            peer.handle_message(&Message::SendCmpct(SendCmpct { enable, version }))
                .unwrap();
            (peer.sendcmpct(), peer.sendcmpct_announce())
        };
        // What a BSV node sends: supported, not announced
        let peer = unconnected();
        assert_eq!(
            (peer.sendcmpct(), peer.sendcmpct_announce()),
            (false, false)
        );
        assert_eq!(send(&peer, 0, 1), (true, false));
        assert_eq!(send(&peer, 1, 1), (true, true));
        // Any non-zero byte is true, as the node reads a bool
        assert_eq!(send(&peer, 0, 1), (true, false));
        assert_eq!(send(&peer, 2, 1), (true, true));
        // Support stays once set; another version changes nothing
        assert_eq!(send(&peer, 0, 2), (true, true));
        // A version other than 1 alone is not support
        let peer = unconnected();
        assert_eq!(send(&peer, 1, 2), (false, false));
        assert_eq!(send(&peer, 1, 0), (false, false));
    }

    #[test]
    fn handshake_reads_the_expected_messages() {
        let version = Version {
            version: crate::messages::PROTOCOL_VERSION,
            user_agent: "/test/".to_string(),
            ..Default::default()
        };
        let v = wire(Message::Version(version.clone()));
        let n = v.len();
        let got = read(v, n, commands::VERSION, "version").unwrap();
        assert!(matches!(got, Message::Version(ref got) if *got == version));
        let v = wire(Message::Verack);
        let n = v.len();
        assert!(matches!(
            read(v, n, commands::VERACK, "verack").unwrap(),
            Message::Verack
        ));
    }

    #[test]
    fn handshake_reports_a_stalled_payload_as_a_timeout() {
        let v = wire(Message::Version(Version::default()));
        let half = MessageHeader::SIZE + (v.len() - MessageHeader::SIZE) / 2;
        match read(v, half, commands::VERSION, "version") {
            Err(ChainGangError::IoError(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::TimedOut);
                assert!(e.to_string().contains("version"), "{e}");
            }
            other => panic!("expected a timeout, got {other:?}"),
        }
    }

    #[test]
    fn handshake_reports_a_stalled_header_as_a_timeout() {
        // Nothing at all, and part of the header
        for stall_at in [0, 10] {
            let v = wire(Message::Version(Version::default()));
            match read(v, stall_at, commands::VERSION, "version") {
                Err(ChainGangError::IoError(e)) => {
                    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
                    assert!(e.to_string().contains("version"), "{e}");
                }
                other => panic!("expected a timeout, got {other:?}"),
            }
        }
    }

    #[test]
    fn handshake_names_an_unexpected_command() {
        let v = wire(Message::Ping(Ping { nonce: 1 }));
        let n = v.len();
        match read(v, n, commands::VERSION, "version") {
            Err(ChainGangError::BadData(msg)) => {
                assert!(msg.contains("version") && msg.contains("ping"), "{msg}");
            }
            other => panic!("expected BadData, got {other:?}"),
        }
    }

    #[test]
    fn send_refusing_an_oversized_payload_keeps_the_peer_connected() {
        use crate::messages::{FilterAdd, MAX_PAYLOAD_SIZE};
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Instant;

        let network = Network::BSV_Regtest;
        let magic = network.magic();
        let version = Version {
            version: crate::messages::PROTOCOL_VERSION,
            user_agent: "fake node".to_string(),
            ..Default::default()
        };

        // A fake node: completes the handshake, then reports each message it
        // reads until the stream ends.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let node_version = version.clone();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _their_version = Message::read(&mut s, magic).unwrap();
            Message::Version(node_version).write(&mut s, magic).unwrap();
            Message::Verack.write(&mut s, magic).unwrap();
            while let Ok(m) = Message::read(&mut s, magic) {
                let _ = tx.send(m);
            }
        });

        let peer = Peer::connect(
            "127.0.0.1".parse().unwrap(),
            port,
            network,
            version,
            Arc::new(PeerNodeFilter::default()),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !peer.connected() {
            assert!(Instant::now() < deadline, "handshake did not complete");
            thread::sleep(Duration::from_millis(10));
        }

        let oversized = Message::FilterAdd(FilterAdd {
            data: vec![0; MAX_PAYLOAD_SIZE as usize],
        });
        match peer.send(&oversized) {
            Err(ChainGangError::IoError(e)) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
            other => panic!("expected the payload to be refused, got {other:?}"),
        }
        assert!(peer.connected(), "a refused payload must not disconnect");

        peer.send(&Message::Verack).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(Message::Verack) => break,
                Ok(_) => continue,
                Err(e) => panic!("the fake node did not receive the verack: {e:?}"),
            }
        }
    }

    #[test]
    fn peer_id_displays_as_a_number() {
        let id = PeerId::new();
        assert_eq!(id.to_string(), format!("{}", id.0));
    }
}
