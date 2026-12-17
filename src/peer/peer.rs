use crate::messages::{
    commands, Message, MessageHeader, Ping, Protoconf, SendLimits, Version, DEFAULT_STREAM_POLICY,
    EXTENDED_PAYLOAD_VERSION, MAX_PAYLOAD_SIZE, MIN_MAX_RECV_PAYLOAD_LENGTH, NODE_BITCOIN_CASH,
    NODE_NETWORK,
};
use crate::network::Network;
use crate::peer::atomic_reader::{command_name, drop_bad_checksum, read_message, AtomicReader};
use crate::util::rx::{Observable, Observer, Single, Subject};
use crate::util::{read_exact_vec, secs_since, ChainGangError, Serializable};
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
    protoconf: Mutex<Option<Protoconf>>,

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
            protoconf: Mutex::new(None),
            weak_self: Mutex::new(None),
        });

        *peer.weak_self.lock().unwrap() = Some(Arc::downgrade(&peer));

        Peer::connect_internal(&peer, version, filter);

        peer
    }

    /// Sends a message to the peer, within [`Peer::send_limits`]
    ///
    /// On a BSV network, a command without a limit of its own is limited to
    /// 1 MiB until the peer's protoconf arrives, and for good with a peer
    /// that never sends one; after it, to the limit the protoconf gives. On a
    /// BTC or BCH network, whose nodes send no protoconf, the limit is
    /// [`MAX_PAYLOAD_SIZE`] (32 MiB), as before protoconf support.
    ///
    /// A message that [`Message::write_with_limits`] refuses before writing
    /// anything (for example a payload over the peer's limit) returns the
    /// error and leaves the peer connected. An error from the stream itself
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
            let limits = self.send_limits();
            if let Err(e) = message.write_with_limits(&mut stream, self.network.magic(), &limits) {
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

    /// The peer's protoconf, once it has sent one
    pub fn protoconf(&self) -> Option<Protoconf> {
        self.protoconf.lock().unwrap().clone()
    }

    /// What the peer accepts, as [`Peer::send`] applies it:
    /// - for commands without a limit of their own, the
    ///   `max_recv_payload_length` of its protoconf. Until a BSV peer sends
    ///   one (and for good if it never does), the legacy 1 MiB
    ///   ([`MIN_MAX_RECV_PAYLOAD_LENGTH`]) every BSV node accepts, as the
    ///   node assumes of a peer. BTC and BCH nodes do not send a protoconf,
    ///   so a peer on a BTC or BCH network is allowed [`MAX_PAYLOAD_SIZE`]
    ///   until it sends one;
    /// - `extmsg`, for payloads over `u32::MAX` bytes, only if its version
    ///   is at least [`EXTENDED_PAYLOAD_VERSION`].
    pub fn send_limits(&self) -> SendLimits {
        let default_max_payload_size = match self.network {
            Network::BSV_Mainnet
            | Network::BSV_Testnet
            | Network::BSV_STN
            | Network::BSV_Regtest => MIN_MAX_RECV_PAYLOAD_LENGTH,
            Network::BTC_Mainnet
            | Network::BTC_Testnet
            | Network::BCH_Mainnet
            | Network::BCH_Testnet => MAX_PAYLOAD_SIZE,
        };
        let max_payload_size = self
            .protoconf
            .lock()
            .unwrap()
            .as_ref()
            .map_or(default_max_payload_size, |p| p.max_recv_payload_length);
        let extended = self
            .version
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|v| v.version >= EXTENDED_PAYLOAD_VERSION);
        SendLimits {
            max_payload_size,
            extended,
        }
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
                    // Timed out part-way through, or a message was dropped
                    // for a bad checksum; read on.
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

        // Then our protoconf, as the node sends its own right after its
        // verack: we accept up to MAX_PAYLOAD_SIZE for commands without a
        // limit of their own, on the default stream
        let protoconf = Message::Protoconf(our_protoconf());
        debug!("{self:?} Write {protoconf:#?}");
        protoconf.write(&mut tcp_stream, magic)?;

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
            Message::Protoconf(protoconf) => {
                // The node disconnects a peer that sends a second one
                let mut ours = self.protoconf.lock().unwrap();
                if ours.is_some() {
                    return Err(ChainGangError::BadData(
                        "Peer sent a second protoconf".to_string(),
                    ));
                }
                *ours = Some(protoconf.clone());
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

/// The protoconf chain-gang sends: what [`MessageHeader::validate`] accepts
/// when given [`MAX_PAYLOAD_SIZE`], on the default stream policy
fn our_protoconf() -> Protoconf {
    Protoconf::new(MAX_PAYLOAD_SIZE, DEFAULT_STREAM_POLICY)
}

/// Reads the handshake message `expected`, named `what` in errors.
///
/// The socket has a read timeout during the handshake. `Message::read` turns a
/// timeout part-way through a payload into `Message::Partial`, which the
/// handshake used to report as "Unexpected command"; this reports it as the
/// timeout it is, whether it comes in the header or the payload.
///
/// A message with a bad checksum is dropped and the next one read, whatever
/// its command, as the node checks the checksum before it looks at the
/// command (`ProcessMessages`), and as after the handshake (see
/// [`read_message`]). Another command with a good checksum is rejected by
/// name. Its payload is hashed as it is read rather than buffered. An
/// `extmsg`, which has no checksum, and a message whose payload is over
/// [`MAX_PAYLOAD_SIZE`] (a block-like command or `tx` may declare more)
/// are rejected from the header alone, whatever their checksum, so the
/// handshake reads at most `MAX_PAYLOAD_SIZE` bytes of a message it will
/// reject.
fn read_handshake_message(
    reader: &mut dyn Read,
    magic: [u8; 4],
    expected: [u8; 12],
    what: &str,
) -> Result<Message, ChainGangError> {
    let mut bad_checksums = 0;
    loop {
        let header = name_timeout(MessageHeader::read(reader), || {
            format!("Timed out waiting for the peer's {what} message")
        })?;
        header.validate(magic, MAX_PAYLOAD_SIZE)?;
        Message::check_payload_size(&header)?;
        let timed_out = || format!("Timed out part-way through the peer's {what} message");
        let unexpected = || {
            ChainGangError::BadData(format!(
                "Expected {what} during the handshake, got {:?}",
                command_name(&header)
            ))
        };
        let checked = if header.command == expected {
            let payload = name_timeout(
                read_exact_vec(reader, header.payload_len(), "message payload"),
                timed_out,
            )?;
            match header.verify_checksum(&payload) {
                Ok(()) => return Message::parse_payload(&header, payload),
                Err(e) => e,
            }
        } else if header.extended.is_some() || header.payload_len() > u64::from(MAX_PAYLOAD_SIZE) {
            return Err(unexpected());
        } else {
            match name_timeout(skip_and_checksum(reader, &header), timed_out)? {
                Ok(()) => return Err(unexpected()),
                Err(e) => e,
            }
        };
        bad_checksums += 1;
        drop_bad_checksum(&header, &checked, bad_checksums, u64::from(bad_checksums))?;
    }
}

/// Reads and discards a basic header's payload, hashing it as it arrives,
/// and returns whether the payload matches the header's checksum: `Ok(Err)`
/// for a bad checksum, and `Err` for a read error
fn skip_and_checksum(
    reader: &mut dyn Read,
    header: &MessageHeader,
) -> Result<Result<(), ChainGangError>, ChainGangError> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut left = header.payload_len();
    let mut chunk = vec![0u8; 64 * 1024];
    while left > 0 {
        let n = left.min(chunk.len() as u64) as usize;
        reader.read_exact(&mut chunk[..n])?;
        hasher.update(&chunk[..n]);
        left -= n as u64;
    }
    let hash = Sha256::digest(hasher.finalize());
    if hash[..4] == header.checksum {
        Ok(Ok(()))
    } else {
        Ok(Err(ChainGangError::BadData(format!(
            "Bad checksum: {:?} != {:?}",
            &hash[..4],
            header.checksum
        ))))
    }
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
            protoconf: Mutex::new(None),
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

    /// A handshake message with a bad checksum is dropped and the next one
    /// read, as the node does, up to MAX_BAD_CHECKSUMS in a row (#316)
    #[test]
    fn handshake_drops_a_bad_checksum() {
        use crate::peer::atomic_reader::MAX_BAD_CHECKSUMS;
        let bad_verack = || {
            let mut v = wire(Message::Verack);
            v[MessageHeader::SIZE - 1] ^= 1;
            v
        };
        for bad in [1, MAX_BAD_CHECKSUMS, MAX_BAD_CHECKSUMS + 1] {
            let mut v = Vec::new();
            for _ in 0..bad {
                v.extend(bad_verack());
            }
            v.extend(wire(Message::Verack));
            let n = v.len();
            match read(v, n, commands::VERACK, "verack") {
                Ok(Message::Verack) => assert!(bad <= MAX_BAD_CHECKSUMS),
                Err(ChainGangError::BadData(m)) => {
                    assert!(bad > MAX_BAD_CHECKSUMS, "{m}");
                    assert!(m.contains("in a row"), "{m}");
                }
                other => panic!("{bad} bad: got {other:?}"),
            }
        }
    }

    /// The checksum is checked before the command, as the node checks it: a
    /// message with a bad checksum is dropped whatever its command, while
    /// another command with a good checksum is still rejected (#333 review)
    #[test]
    fn handshake_checks_the_checksum_before_the_command() {
        let corrupt = |m: Message| {
            let mut v = wire(m);
            v[MessageHeader::SIZE - 1] ^= 1;
            v
        };
        // A bad-checksum ping, with a payload, and sendheaders, without
        let mut v = corrupt(Message::Ping(Ping { nonce: 9 }));
        v.extend(corrupt(Message::SendHeaders));
        v.extend(wire(Message::Verack));
        let n = v.len();
        assert!(matches!(
            read(v, n, commands::VERACK, "verack"),
            Ok(Message::Verack)
        ));
        // A good ping is still the wrong command
        let mut v = wire(Message::Ping(Ping { nonce: 9 }));
        v.extend(wire(Message::Verack));
        let n = v.len();
        match read(v, n, commands::VERACK, "verack") {
            Err(ChainGangError::BadData(m)) => {
                assert!(
                    m.contains("Expected verack during the handshake, got \"ping\""),
                    "{m}"
                )
            }
            other => panic!("expected the ping to be rejected, got {other:?}"),
        }
        // As is an extmsg, which has no checksum, from its header alone
        let ext = MessageHeader {
            magic: MAGIC,
            command: commands::EXTMSG,
            payload_size: u32::MAX,
            checksum: [0; 4],
            extended: Some(crate::messages::ExtendedMessageHeader {
                command: commands::PING,
                payload_size: 8,
            }),
        };
        let mut v = Vec::new();
        ext.write(&mut v).unwrap();
        let n = v.len();
        match read(v, n, commands::VERACK, "verack") {
            Err(ChainGangError::BadData(m)) => assert!(m.contains("got \"ping\""), "{m}"),
            other => panic!("expected the extmsg to be rejected, got {other:?}"),
        }
    }

    /// An unexpected message whose payload is over MAX_PAYLOAD_SIZE is
    /// rejected from its header, before any of the payload is read, so the
    /// handshake reads no more of it than before checksums were checked
    /// (#333 review)
    #[test]
    fn handshake_rejects_an_oversized_unexpected_message_from_its_header() {
        for command in [commands::BLOCK, commands::TX] {
            let header = |payload_size: u32| MessageHeader {
                magic: MAGIC,
                command,
                payload_size,
                checksum: [0; 4],
                extended: None,
            };
            // Only the header arrives; reading any payload would time out
            let mut v = Vec::new();
            header(MAX_PAYLOAD_SIZE + 1).write(&mut v).unwrap();
            let n = v.len();
            match read(v, n, commands::VERACK, "verack") {
                Err(ChainGangError::BadData(m)) => {
                    assert!(m.contains("Expected verack during the handshake"), "{m}")
                }
                other => panic!("expected a rejection from the header, got {other:?}"),
            }
            // At MAX_PAYLOAD_SIZE the payload is read and its checksum checked
            let mut v = Vec::new();
            header(MAX_PAYLOAD_SIZE).write(&mut v).unwrap();
            let n = v.len();
            match read(v, n, commands::VERACK, "verack") {
                Err(ChainGangError::IoError(e)) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
                other => panic!("expected the payload to be read, got {other:?}"),
            }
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

    /// Connects to a fake node that answers the handshake as the node does,
    /// with its version, verack and then `protoconfs`, and reports each
    /// message it reads
    fn fake_node(
        node_protocol: u32,
        protoconfs: Vec<Protoconf>,
    ) -> (Arc<Peer>, std::sync::mpsc::Receiver<Message>) {
        fake_node_on(Network::BSV_Regtest, node_protocol, protoconfs)
    }

    /// [`fake_node`] on `network`
    fn fake_node_on(
        network: Network,
        node_protocol: u32,
        protoconfs: Vec<Protoconf>,
    ) -> (Arc<Peer>, std::sync::mpsc::Receiver<Message>) {
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Instant;

        let magic = network.magic();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let node_version = Version {
            version: node_protocol,
            user_agent: "fake node".to_string(),
            ..Default::default()
        };
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _their_version = Message::read(&mut s, magic).unwrap();
            Message::Version(node_version).write(&mut s, magic).unwrap();
            Message::Verack.write(&mut s, magic).unwrap();
            for p in protoconfs {
                Message::Protoconf(p).write(&mut s, magic).unwrap();
            }
            while let Ok(m) = Message::read(&mut s, magic) {
                let _ = tx.send(m);
            }
        });
        let peer = Peer::connect(
            "127.0.0.1".parse().unwrap(),
            port,
            network,
            Version {
                version: crate::messages::PROTOCOL_VERSION,
                ..Default::default()
            },
            Arc::new(PeerNodeFilter::default()),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !peer.connected() && peer.protoconf().is_none() {
            assert!(Instant::now() < deadline, "handshake did not complete");
            thread::sleep(Duration::from_millis(10));
        }
        (peer, rx)
    }

    fn wait_for(what: &str, done: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn the_handshake_sends_a_protoconf_and_applies_the_peers() {
        use crate::messages::FilterAdd;
        let advertised = 3_000_000;
        let (peer, rx) = fake_node(
            crate::messages::PROTOCOL_VERSION,
            vec![Protoconf::new(advertised, "BlockPriority,Default")],
        );
        // Our verack, then our protoconf as the node sends its own, then the ping
        let first: Vec<Message> = (0..3)
            .map(|_| rx.recv_timeout(Duration::from_secs(10)).unwrap())
            .collect();
        assert_eq!(first[0], Message::Verack);
        assert_eq!(
            first[1],
            Message::Protoconf(Protoconf::new(MAX_PAYLOAD_SIZE, "Default"))
        );
        assert!(matches!(first[2], Message::Ping(_)));

        wait_for("the peer's protoconf", || peer.protoconf().is_some());
        assert_eq!(
            peer.protoconf(),
            Some(Protoconf::new(advertised, "BlockPriority,Default"))
        );
        assert_eq!(
            peer.send_limits(),
            SendLimits {
                max_payload_size: advertised,
                extended: true,
            }
        );
        // Over the peer's limit is refused, and the peer stays connected; at
        // it, over the legacy 1 MiB assumed before a protoconf, is sent
        let filter = |payload: usize| {
            // A varint of 5 bytes, then the data
            Message::FilterAdd(FilterAdd {
                data: vec![0; payload - 5],
            })
        };
        match peer.send(&filter(advertised as usize + 1)) {
            Err(ChainGangError::IoError(e)) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
            other => panic!("expected the payload to be refused, got {other:?}"),
        }
        assert!(peer.connected());
        peer.send(&filter(advertised as usize)).unwrap();
    }

    #[test]
    fn a_peer_before_70016_is_not_sent_extmsg() {
        let (peer, _rx) = fake_node(70015, vec![Protoconf::new(2_097_152, "Default")]);
        wait_for("the peer's protoconf", || peer.protoconf().is_some());
        assert!(!peer.send_limits().extended);
    }

    #[test]
    fn before_its_protoconf_a_peer_is_sent_at_most_1_mib() {
        let (peer, _rx) = fake_node(crate::messages::PROTOCOL_VERSION, vec![]);
        assert_eq!(peer.protoconf(), None);
        assert_eq!(
            peer.send_limits().max_payload_size,
            crate::messages::MIN_MAX_RECV_PAYLOAD_LENGTH
        );
    }

    #[test]
    fn a_btc_or_bch_peer_without_a_protoconf_is_sent_up_to_32_mib() {
        use crate::messages::{Inv, InvVect, INV_VECT_TX};
        use crate::util::Hash256;
        for network in [
            Network::BTC_Mainnet,
            Network::BTC_Testnet,
            Network::BCH_Mainnet,
            Network::BCH_Testnet,
        ] {
            let (peer, rx) = fake_node_on(network, crate::messages::PROTOCOL_VERSION, vec![]);
            wait_for("the handshake", || peer.connected());
            assert_eq!(peer.protoconf(), None);
            assert_eq!(peer.send_limits().max_payload_size, MAX_PAYLOAD_SIZE);
            // 50,000 entries: 1,800,003 bytes, over the BSV default of 1 MiB
            let getdata = Message::GetData(Inv {
                objects: vec![
                    InvVect {
                        obj_type: INV_VECT_TX,
                        hash: Hash256::default(),
                    };
                    50_000
                ],
            });
            peer.send(&getdata).unwrap();
            assert!(peer.connected());
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                match rx.recv_timeout(left) {
                    Ok(Message::GetData(inv)) => {
                        assert_eq!(inv.objects.len(), 50_000);
                        break;
                    }
                    Ok(_) => continue,
                    Err(e) => panic!("{network}: the fake node did not get the getdata: {e:?}"),
                }
            }
        }
    }

    #[test]
    fn a_second_protoconf_disconnects() {
        let p = Protoconf::new(2_097_152, "Default");
        let (peer, _rx) = fake_node(crate::messages::PROTOCOL_VERSION, vec![p.clone(), p]);
        wait_for("the disconnect", || {
            peer.protoconf().is_some() && !peer.connected()
        });
    }

    #[test]
    fn peer_id_displays_as_a_number() {
        let id = PeerId::new();
        assert_eq!(id.to_string(), format!("{}", id.0));
    }
}
