use crate::messages::addr::{Addr, AddrV2};
use crate::messages::block::Block;
use crate::messages::block_locator::BlockLocator;
use crate::messages::fee_filter::FeeFilter;
use crate::messages::filter_add::FilterAdd;
use crate::messages::filter_load::FilterLoad;
use crate::messages::headers::Headers;
use crate::messages::inv::Inv;
use crate::messages::merkle_block::MerkleBlock;
use crate::messages::message_header::{ExtendedMessageHeader, MessageHeader};
use crate::messages::ping::Ping;
use crate::messages::protoconf::Protoconf;
use crate::messages::reject::Reject;
use crate::messages::send_cmpct::SendCmpct;
use crate::messages::tx::Tx;
use crate::messages::version::Version;
use crate::messages::Authch;
use crate::messages::Authresp;
use crate::messages::Blocktxn;
use crate::messages::Cmpctblock;
use crate::messages::Createstrm;
use crate::messages::Datareftx;
use crate::messages::Dsdetected;
use crate::messages::Getblocktxn;
use crate::messages::HdrsEn;
use crate::messages::Revokemid;
use crate::messages::Streamack;

use crate::util::{read_exact_vec, ChainGangError, Serializable};
use sha2::{Digest, Sha256};

use std::fmt;
use std::io;
use std::io::{Cursor, Read, Write};

/// Checksum to use when there is an empty payload
pub const NO_CHECKSUM: [u8; 4] = [0x5d, 0xf6, 0xe0, 0xe2];

/// Max message payload size (32MB) for commands without a limit of their own
///
/// `tx` is limited to [`MAX_TX_PAYLOAD_SIZE`], `getblocktxn` to
/// [`MAX_GETBLOCKTXN_PAYLOAD_SIZE`], and `block`, `cmpctblock` and `blocktxn`
/// only by the `u32` payload size field. See
/// [`MessageHeader::max_payload_size`].
pub const MAX_PAYLOAD_SIZE: u32 = 0x02000000;

/// The largest block-like payload (`block`, `cmpctblock`, `blocktxn`)
/// accepted: `u32::MAX` bytes (4 GiB minus one byte), the most a plain
/// header can declare, as before extmsg support. The node's maximum block
/// size is unlimited by default, but chain-gang holds a payload in memory,
/// so a peer must not be able to make it buffer without limit. Sending is
/// not limited by this.
///
/// The node sends a message as an extmsg only when its payload is over
/// `u32::MAX` bytes, so every block-like extmsg a node sends is over this
/// limit. Reading one is an error, and [`Peer`](crate::peer::Peer) then
/// disconnects. Because chain-gang announces protocol 70016, the node does
/// send such a block, so requesting it again after reconnecting leads to
/// the same disconnect, and so on for as long as it is requested. A peer
/// below protocol 70016 is never sent such a block, so it stays connected
/// but never gets the block either.
pub const MAX_BLOCK_PAYLOAD_SIZE: u64 = u32::MAX as u64;

/// Max payload size of a `tx` message: the consensus maximum transaction size
/// after Genesis (1 GB), as the node's `GetMaxMessageLength`
pub const MAX_TX_PAYLOAD_SIZE: u32 = 1_000_000_000;

/// Max payload size of a `getblocktxn` message
///
/// As the node's `GetMaxMessageLength`: the largest block divided by a
/// 215-byte minimum transaction, times a 6-byte short transaction ID, plus
/// the size of a message header. The largest block payload chain-gang can
/// receive is `u32::MAX` bytes.
pub const MAX_GETBLOCKTXN_PAYLOAD_SIZE: u32 = (u32::MAX / 215) * 6 + MessageHeader::SIZE as u32;

/// Max payload size of a `protoconf` message: the legacy 1 MiB limit, as
/// the node's `GetMaxMessageLength`
pub const MAX_PROTOCONF_PAYLOAD_SIZE: u32 = 1_048_576;

/// Message commands for the header
pub mod commands {
    /// [Addr command] <https://en.bitcoin.it/wiki/Protocol_documentation#addr>
    pub const ADDR: [u8; 12] = *b"addr\0\0\0\0\0\0\0\0";

    /// [Addr version 2 command] <https://github.com/bitcoin/bips/blob/master/bip-0155.mediawiki>
    pub const ADDRV2: [u8; 12] = *b"addrv2\0\0\0\0\0\0";

    /// [Alert command] <https://en.bitcoin.it/wiki/Protocol_documentation#alert> (deprecated)
    pub const ALERT: [u8; 12] = *b"alert\0\0\0\0\0\0\0";

    /// [Block command] <https://en.bitcoin.it/wiki/Protocol_documentation#block>
    pub const BLOCK: [u8; 12] = *b"block\0\0\0\0\0\0\0";

    /// [Block transaction command] <https://en.bitcoin.it/wiki/Protocol_documentation#blocktxn>
    pub const BLOCKTXN: [u8; 12] = *b"blocktxn\0\0\0\0";

    /// [Compact block command] <https://en.bitcoin.it/wiki/Protocol_documentation#cmpctblock>
    pub const CMPCTBLOCK: [u8; 12] = *b"cmpctblock\0\0";

    /// [Inventory command] <https://en.bitcoin.it/wiki/Protocol_documentation#inv>
    pub const INV: [u8; 12] = *b"inv\0\0\0\0\0\0\0\0\0";

    /// [Fee filter command] <https://en.bitcoin.it/wiki/Protocol_documentation#feefilter>
    pub const FEEFILTER: [u8; 12] = *b"feefilter\0\0\0";

    /// [Filter add command] <https://en.bitcoin.it/wiki/Protocol_documentation#filterload.2C_filteradd.2C_filterclear.2C_merkleblock>
    pub const FILTERADD: [u8; 12] = *b"filteradd\0\0\0";

    /// [Filter clear command] <https://en.bitcoin.it/wiki/Protocol_documentation#filterload.2C_filteradd.2C_filterclear.2C_merkleblock>
    pub const FILTERCLEAR: [u8; 12] = *b"filterclear\0";

    /// [Filter load command] <https://en.bitcoin.it/wiki/Protocol_documentation#filterload.2C_filteradd.2C_filterclear.2C_merkleblock>
    pub const FILTERLOAD: [u8; 12] = *b"filterload\0\0";

    /// [Get addr command] <https://en.bitcoin.it/wiki/Protocol_documentation#getaddr>
    pub const GETADDR: [u8; 12] = *b"getaddr\0\0\0\0\0";

    /// [Get blocks command] <https://en.bitcoin.it/wiki/Protocol_documentation#getblocks>
    pub const GETBLOCKS: [u8; 12] = *b"getblocks\0\0\0";

    /// [Get block transaction command] <https://en.bitcoin.it/wiki/Protocol_documentation#getblocktxn>
    pub const GETBLOCKTXN: [u8; 12] = *b"getblocktxn\0";

    /// [Get data command] <https://en.bitcoin.it/wiki/Protocol_documentation#getdata>
    pub const GETDATA: [u8; 12] = *b"getdata\0\0\0\0\0";

    /// [Get headers command] <https://en.bitcoin.it/wiki/Protocol_documentation#getheaders>
    pub const GETHEADERS: [u8; 12] = *b"getheaders\0\0";

    /// [Headers command] <https://en.bitcoin.it/wiki/Protocol_documentation#headers>
    pub const HEADERS: [u8; 12] = *b"headers\0\0\0\0\0";

    /// [Mempool command] <https://en.bitcoin.it/wiki/Protocol_documentation#mempool>
    pub const MEMPOOL: [u8; 12] = *b"mempool\0\0\0\0\0";

    /// [Merkle block] <https://en.bitcoin.it/wiki/Protocol_documentation#filterload.2C_filteradd.2C_filterclear.2C_merkleblock>
    pub const MERKLEBLOCK: [u8; 12] = *b"merkleblock\0";

    /// [Not found command] <https://en.bitcoin.it/wiki/Protocol_documentation#notfound>
    pub const NOTFOUND: [u8; 12] = *b"notfound\0\0\0\0";

    /// [Ping command] <https://en.bitcoin.it/wiki/Protocol_documentation#ping>
    pub const PING: [u8; 12] = *b"ping\0\0\0\0\0\0\0\0";

    /// [Pong command] <https://en.bitcoin.it/wiki/Protocol_documentation#pong>
    pub const PONG: [u8; 12] = *b"pong\0\0\0\0\0\0\0\0";

    /// [Reject command] <https://en.bitcoin.it/wiki/Protocol_documentation#reject>
    pub const REJECT: [u8; 12] = *b"reject\0\0\0\0\0\0";

    /// [Send compact command] <https://en.bitcoin.it/wiki/Protocol_documentation#sendcmpct>
    pub const SENDCMPCT: [u8; 12] = *b"sendcmpct\0\0\0";

    /// [Send headers command] <https://en.bitcoin.it/wiki/Protocol_documentation#sendheaders>
    pub const SENDHEADERS: [u8; 12] = *b"sendheaders\0";

    /// [Transaction command] <https://en.bitcoin.it/wiki/Protocol_documentation#tx>
    pub const TX: [u8; 12] = *b"tx\0\0\0\0\0\0\0\0\0\0";

    /// [Version command] <https://en.bitcoin.it/wiki/Protocol_documentation#version>
    pub const VERSION: [u8; 12] = *b"version\0\0\0\0\0";

    /// [Version acknowledgement command] <https://en.bitcoin.it/wiki/Protocol_documentation#verack>
    pub const VERACK: [u8; 12] = *b"verack\0\0\0\0\0\0";

    // New commands
    /// [protocol configuration parameters] <https://github.com/bitcoin-sv-specs/protocol/blob/master/p2p/protoconf.md>
    pub const PROTOCONF: [u8; 12] = *b"protoconf\0\0\0";

    /// [authch P2p message format] <https://github.com/bitcoin-sv/bitcoin-sv/blob/master/doc/release-notes.md#authch-p2p-message-format>
    pub const AUTHCH: [u8; 12] = *b"authch\0\0\0\0\0\0";

    /// [createstrm message format] <https://github.com/bitcoin-sv-specs/protocol/blob/master/p2p/multistreams.md>
    pub const CREATESTRM: [u8; 12] = *b"createstrm\0\0";

    /// [streamack message format] <https://github.com/bitcoin-sv-specs/protocol/blob/master/p2p/multistreams.md>
    pub const STREAMACK: [u8; 12] = *b"streamack\0\0\0";

    /// [sendaddrv2 message format] <https://github.com/bitcoin/bips/blob/master/bip-0155.mediawiki>
    pub const SENDADDRV2: [u8; 12] = *b"sendaddrv2\0\0";

    /// An extended message, whose header carries the real command and a
    /// 64-bit payload size (protocol 70016)
    pub const EXTMSG: [u8; 12] = *b"extmsg\0\0\0\0\0\0";

    /// Answers an `authch` challenge
    pub const AUTHRESP: [u8; 12] = *b"authresp\0\0\0\0";

    /// An early notice that a miner ID is revoked
    pub const REVOKEMID: [u8; 12] = *b"revokemid\0\0\0";

    /// Requests enriched headers (`hdrsen`) following a block locator
    pub const GETHDRSEN: [u8; 12] = *b"gethdrsen\0\0\0";

    /// Requests that new blocks be announced with enriched headers
    pub const SENDHDRSEN: [u8; 12] = *b"sendhdrsen\0\0";

    /// Enriched headers, read as
    /// [`Message::HdrsEn`](super::Message::HdrsEn)
    pub const HDRSEN: [u8; 12] = *b"hdrsen\0\0\0\0\0\0";

    /// A double-spend detected notice, read as
    /// [`Message::Dsdetected`](super::Message::Dsdetected)
    pub const DSDETECTED: [u8; 12] = *b"dsdetected\0\0";

    /// A miner ID data reference transaction, read as
    /// [`Message::Datareftx`](super::Message::Datareftx)
    pub const DATAREFTX: [u8; 12] = *b"datareftx\0\0\0";
}

/// Bitcoin peer-to-peer message with its payload
#[derive(PartialEq, Eq, Hash, Clone)]
pub enum Message {
    /// Advertises known network addresses of peers
    Addr(Addr),
    /// Advertises known network addresses of peers (version 2, BIP-155)
    AddrV2(AddrV2),
    /// A full block
    Block(Block),
    /// Sets the minimum fee rate for transactions to be relayed to this peer
    FeeFilter(FeeFilter),
    /// Adds a data element to the peer's bloom filter
    FilterAdd(FilterAdd),
    /// Removes the peer's current bloom filter
    FilterClear,
    /// Sets a bloom filter on the connection
    FilterLoad(FilterLoad),
    /// Requests known peer addresses
    GetAddr,
    /// Requests an inv of blocks following a block locator
    GetBlocks(BlockLocator),
    /// Requests objects identified by an inventory list
    GetData(Inv),
    /// Requests block headers following a block locator
    GetHeaders(BlockLocator),
    /// A list of block headers
    Headers(Headers),
    /// Advertises objects the peer knows about via an inventory list
    Inv(Inv),
    /// Requests an inv of the transactions in the peer's mempool
    Mempool,
    /// A block matched against a bloom filter with its partial merkle tree
    MerkleBlock(MerkleBlock),
    /// Response indicating requested objects were not found
    NotFound(Inv),
    /// An unknown or unsupported message identified by its command string
    Other(String),
    /// A message whose header was read but whose payload is not yet available
    Partial(MessageHeader),
    /// Keepalive request with a nonce
    Ping(Ping),
    /// Keepalive response echoing a ping nonce
    Pong(Ping),
    /// Notifies the peer that a message was rejected
    Reject(Reject),
    /// Requests that new blocks be announced via headers messages
    SendHeaders,
    /// Announces support for compact block relay (BIP-152)
    SendCmpct(SendCmpct),
    /// A single transaction
    Tx(Tx),
    /// Acknowledges a version message, completing the handshake
    Verack,
    /// Advertises the peer's protocol version and capabilities
    Version(Version),
    /// Advertises protocol configuration parameters (BSV protoconf)
    Protoconf(Protoconf),
    /// Starts the BSV authentication handshake
    Authch(Authch),
    /// Requests creation of a new stream (BSV multistreams)
    Createstrm(Createstrm),
    /// Acknowledges a stream creation request (BSV multistreams)
    Streamack(Streamack),
    /// A compact block (BIP-152)
    Cmpctblock(Cmpctblock),
    /// Requests specific transactions from a block (BIP-152)
    Getblocktxn(Getblocktxn),
    /// Provides specific transactions from a block (BIP-152)
    Blocktxn(Blocktxn),
    /// Signals support for addrv2 messages (BIP-155)
    SendAddrV2,
    /// Answers an `authch` challenge
    Authresp(Authresp),
    /// An early notice that a miner ID is revoked
    Revokemid(Revokemid),
    /// Requests enriched block headers following a block locator
    GetHdrsEn(BlockLocator),
    /// Requests that new blocks be announced with enriched headers
    SendHdrsEn,
    /// Enriched block headers, the answer to `gethdrsen`
    HdrsEn(HdrsEn),
    /// A notice that blocks holding a double spend attempt were seen
    Dsdetected(Dsdetected),
    /// A miner ID data reference transaction and its merkle proof
    Datareftx(Datareftx),
}

impl Message {
    /// Reads a Bitcoin P2P message with its payload from bytes
    ///
    /// It's possible for a message's header to be read but not its payload. In this case, the
    /// return value is not an Error but a Partial message, and the complete message may be read
    /// later using read_partial.
    pub fn read(reader: &mut dyn Read, magic: [u8; 4]) -> Result<Self, ChainGangError> {
        let header = MessageHeader::read(reader)?;
        header.validate(magic, MAX_PAYLOAD_SIZE)?;
        match Message::read_partial(reader, &header) {
            Ok(msg) => Ok(msg),
            Err(e) => {
                if let ChainGangError::IoError(ref e) = e {
                    // Depending on platform, either TimedOut or WouldBlock may be returned to indicate a non-error timeout
                    if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock
                    {
                        return Ok(Message::Partial(header));
                    }
                }
                Err(e)
            }
        }
    }

    /// Reads the complete message given a message header
    ///
    /// It may be used after read() returns Message::Partial.
    pub fn read_partial(
        reader: &mut dyn Read,
        header: &MessageHeader,
    ) -> Result<Self, ChainGangError> {
        Self::check_payload_size(header)?;
        // payload_size may be up to MAX_BLOCK_PAYLOAD_SIZE for block-like
        // commands and 1 GB for tx (see MessageHeader::max_payload_len), so the buffer grows with the
        // bytes that arrive rather than being sized from it (#164).
        let payload = read_exact_vec(reader, header.payload_len(), "message payload")?;
        Self::from_payload(header, payload)
    }

    /// Rejects a payload size the command cannot have, before any of the
    /// payload is read: the commands that carry no payload must declare none.
    pub fn check_payload_size(header: &MessageHeader) -> Result<(), ChainGangError> {
        const EMPTY: [[u8; 12]; 7] = [
            commands::FILTERCLEAR,
            commands::GETADDR,
            commands::MEMPOOL,
            commands::SENDHEADERS,
            commands::VERACK,
            commands::SENDADDRV2,
            commands::SENDHDRSEN,
        ];
        if header.payload_len() != 0 && EMPTY.contains(&header.message_command()) {
            return Err(ChainGangError::BadData("Bad payload".to_string()));
        }
        Ok(())
    }

    /// Parses a message from its header and its whole payload, checking the
    /// payload's length and its checksum.
    ///
    /// Every message's checksum is checked, an empty payload's included, as
    /// the node does (`net_processing.cpp`, `ProcessMessages`). An `extmsg`
    /// has no checksum.
    ///
    /// Takes the payload by value so a caller that has buffered it, such as
    /// the peer loop, hands it over without a copy (#272).
    pub fn from_payload(header: &MessageHeader, payload: Vec<u8>) -> Result<Self, ChainGangError> {
        Self::check_payload_len(header, &payload)?;
        header.verify_checksum(&payload)?;
        Self::parse_payload(header, payload)
    }

    /// Checks a payload's length against its header
    fn check_payload_len(header: &MessageHeader, payload: &[u8]) -> Result<(), ChainGangError> {
        // The one list of commands that carry no payload.
        Self::check_payload_size(header)?;
        if payload.len() as u64 != header.payload_len() {
            return Err(ChainGangError::BadData(format!(
                "Payload is {} bytes but the header declares {}",
                payload.len(),
                header.payload_len()
            )));
        }
        Ok(())
    }

    /// Parses a payload whose length and checksum have been checked
    pub(crate) fn parse_payload(
        header: &MessageHeader,
        payload: Vec<u8>,
    ) -> Result<Self, ChainGangError> {
        // An extmsg is read as the message it carries
        let command = header.message_command();
        // Addr
        if command == commands::ADDR {
            let addr = Addr::read(&mut Cursor::new(payload))?;
            return Ok(Message::Addr(addr));
        }

        // AddrV2
        if command == commands::ADDRV2 {
            let addr = AddrV2::read(&mut Cursor::new(payload))?;
            return Ok(Message::AddrV2(addr));
        }

        // Block
        if command == commands::BLOCK {
            let block = Block::read(&mut Cursor::new(payload))?;
            return Ok(Message::Block(block));
        }

        // Feefilter
        if command == commands::FEEFILTER {
            let feefilter = FeeFilter::read(&mut Cursor::new(payload))?;
            return Ok(Message::FeeFilter(feefilter));
        }

        // FilterAdd
        if command == commands::FILTERADD {
            let filter_add = FilterAdd::read(&mut Cursor::new(payload))?;
            filter_add.validate()?;
            return Ok(Message::FilterAdd(filter_add));
        }

        // FilterClear
        if command == commands::FILTERCLEAR {
            return Ok(Message::FilterClear);
        }

        // FilterLoad
        if command == commands::FILTERLOAD {
            let filter_load = FilterLoad::read(&mut Cursor::new(payload))?;
            filter_load.validate()?;
            return Ok(Message::FilterLoad(filter_load));
        }

        // Getaddr
        if command == commands::GETADDR {
            return Ok(Message::GetAddr);
        }

        // Getblocks
        if command == commands::GETBLOCKS {
            let block_locator = BlockLocator::read(&mut Cursor::new(payload))?;
            return Ok(Message::GetBlocks(block_locator));
        }

        // Getdata
        if command == commands::GETDATA {
            let inv = Inv::read(&mut Cursor::new(payload))?;
            return Ok(Message::GetData(inv));
        }

        // Getheaders
        if command == commands::GETHEADERS {
            let block_locator = BlockLocator::read(&mut Cursor::new(payload))?;
            return Ok(Message::GetHeaders(block_locator));
        }

        // Headers
        if command == commands::HEADERS {
            let headers = Headers::read(&mut Cursor::new(payload))?;
            return Ok(Message::Headers(headers));
        }

        // Inv
        if command == commands::INV {
            let inv = Inv::read(&mut Cursor::new(payload))?;
            return Ok(Message::Inv(inv));
        }

        // Mempool
        if command == commands::MEMPOOL {
            return Ok(Message::Mempool);
        }

        // MerkleBlock
        if command == commands::MERKLEBLOCK {
            let merkle_block = MerkleBlock::read(&mut Cursor::new(payload))?;
            return Ok(Message::MerkleBlock(merkle_block));
        }

        // Notfound
        if command == commands::NOTFOUND {
            let inv = Inv::read(&mut Cursor::new(payload))?;
            return Ok(Message::NotFound(inv));
        }

        // Ping
        if command == commands::PING {
            let ping = Ping::read(&mut Cursor::new(payload))?;
            return Ok(Message::Ping(ping));
        }

        // Pong
        if command == commands::PONG {
            let pong = Ping::read(&mut Cursor::new(payload))?;
            return Ok(Message::Pong(pong));
        }

        // Reject
        if command == commands::REJECT {
            let reject = Reject::read(&mut Cursor::new(payload))?;
            return Ok(Message::Reject(reject));
        }

        // Sendcmpct
        if command == commands::SENDCMPCT {
            let sendcmpct = SendCmpct::read(&mut Cursor::new(payload))?;
            return Ok(Message::SendCmpct(sendcmpct));
        }

        // Sendheaders
        if command == commands::SENDHEADERS {
            return Ok(Message::SendHeaders);
        }

        // Tx
        if command == commands::TX {
            let tx = Tx::read(&mut Cursor::new(payload))?;
            return Ok(Message::Tx(tx));
        }

        // Version
        if command == commands::VERSION {
            let version = Version::read(&mut Cursor::new(payload))?;
            version.validate()?;
            return Ok(Message::Version(version));
        }

        // Verack
        if command == commands::VERACK {
            return Ok(Message::Verack);
        }
        // New messages
        if command == commands::PROTOCONF {
            let protoconf = Protoconf::read(&mut Cursor::new(payload))?;
            protoconf.validate()?;
            return Ok(Message::Protoconf(protoconf));
        }

        if command == commands::AUTHCH {
            let authch = Authch::read(&mut Cursor::new(payload))?;
            authch.validate()?;
            return Ok(Message::Authch(authch));
        }

        if command == commands::CREATESTRM {
            let createstrm = Createstrm::read(&mut Cursor::new(payload))?;
            createstrm.validate()?;
            return Ok(Message::Createstrm(createstrm));
        }

        if command == commands::STREAMACK {
            let streamack = Streamack::read(&mut Cursor::new(payload))?;
            streamack.validate()?;
            return Ok(Message::Streamack(streamack));
        }

        if command == commands::CMPCTBLOCK {
            let cmpctblock = Cmpctblock::read(&mut Cursor::new(payload))?;
            cmpctblock.validate()?;
            return Ok(Message::Cmpctblock(cmpctblock));
        }

        if command == commands::GETBLOCKTXN {
            let getblocktxn = Getblocktxn::read(&mut Cursor::new(payload))?;
            return Ok(Message::Getblocktxn(getblocktxn));
        }

        if command == commands::BLOCKTXN {
            let blocktxn = Blocktxn::read(&mut Cursor::new(payload))?;
            return Ok(Message::Blocktxn(blocktxn));
        }

        //SendAddrV2(SendAddrV2),
        if command == commands::SENDADDRV2 {
            return Ok(Message::SendAddrV2);
        }

        if command == commands::AUTHRESP {
            let authresp = Authresp::read(&mut Cursor::new(payload))?;
            authresp.validate()?;
            return Ok(Message::Authresp(authresp));
        }

        if command == commands::REVOKEMID {
            let revokemid = Revokemid::read(&mut Cursor::new(payload))?;
            return Ok(Message::Revokemid(revokemid));
        }

        if command == commands::GETHDRSEN {
            let block_locator = BlockLocator::read(&mut Cursor::new(payload))?;
            return Ok(Message::GetHdrsEn(block_locator));
        }

        if command == commands::SENDHDRSEN {
            return Ok(Message::SendHdrsEn);
        }

        if command == commands::HDRSEN {
            let hdrsen = HdrsEn::read(&mut Cursor::new(payload))?;
            return Ok(Message::HdrsEn(hdrsen));
        }

        if command == commands::DSDETECTED {
            let dsdetected = Dsdetected::read(&mut Cursor::new(payload))?;
            return Ok(Message::Dsdetected(dsdetected));
        }

        if command == commands::DATAREFTX {
            let datareftx = Datareftx::read(&mut Cursor::new(payload))?;
            return Ok(Message::Datareftx(datareftx));
        }

        // Unknown message
        let command = String::from_utf8(command.to_vec()).unwrap_or_else(|_| "Unknown".to_string());
        Ok(Message::Other(command))
    }

    /// Writes a Bitcoin P2P message with its payload to bytes, within
    /// [`SendLimits::default`]
    pub fn write(&self, writer: &mut dyn Write, magic: [u8; 4]) -> io::Result<()> {
        self.write_with_limits(writer, magic, &SendLimits::default())
    }

    /// Writes a Bitcoin P2P message with its payload to bytes, refusing a
    /// payload the receiver would refuse. Nothing is written when it is
    /// refused.
    pub fn write_with_limits(
        &self,
        writer: &mut dyn Write,
        magic: [u8; 4],
        limits: &SendLimits,
    ) -> io::Result<()> {
        use self::commands::*;
        match self {
            Message::Addr(p) => write_with_payload(writer, ADDR, p, magic, limits),
            Message::AddrV2(p) => write_with_payload(writer, ADDRV2, p, magic, limits),
            Message::Block(p) => write_with_payload(writer, BLOCK, p, magic, limits),
            Message::FeeFilter(p) => write_with_payload(writer, FEEFILTER, p, magic, limits),
            Message::FilterAdd(p) => write_with_payload(writer, FILTERADD, p, magic, limits),
            Message::FilterClear => write_without_payload(writer, FILTERCLEAR, magic),
            Message::FilterLoad(p) => write_with_payload(writer, FILTERLOAD, p, magic, limits),
            Message::GetAddr => write_without_payload(writer, GETADDR, magic),
            Message::GetBlocks(p) => write_with_payload(writer, GETBLOCKS, p, magic, limits),
            Message::GetData(p) => write_with_payload(writer, GETDATA, p, magic, limits),
            Message::GetHeaders(p) => write_with_payload(writer, GETHEADERS, p, magic, limits),
            Message::Headers(p) => write_with_payload(writer, HEADERS, p, magic, limits),
            Message::Mempool => write_without_payload(writer, MEMPOOL, magic),
            Message::MerkleBlock(p) => write_with_payload(writer, MERKLEBLOCK, p, magic, limits),
            Message::NotFound(p) => write_with_payload(writer, NOTFOUND, p, magic, limits),
            Message::Inv(p) => write_with_payload(writer, INV, p, magic, limits),
            Message::Other(s) => Err(io::Error::new(io::ErrorKind::InvalidData, s.as_str())),
            Message::Partial(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Cannot write partial message".to_string(),
            )),
            Message::Ping(p) => write_with_payload(writer, PING, p, magic, limits),
            Message::Pong(p) => write_with_payload(writer, PONG, p, magic, limits),
            Message::Reject(p) => write_with_payload(writer, REJECT, p, magic, limits),
            Message::SendHeaders => write_without_payload(writer, SENDHEADERS, magic),
            Message::SendCmpct(p) => write_with_payload(writer, SENDCMPCT, p, magic, limits),
            Message::Tx(p) => write_with_payload(writer, TX, p, magic, limits),
            Message::Verack => write_without_payload(writer, VERACK, magic),
            Message::Version(v) => write_with_payload(writer, VERSION, v, magic, limits),
            // New messages
            Message::Protoconf(p) => write_with_payload(writer, PROTOCONF, p, magic, limits),
            Message::Authch(p) => write_with_payload(writer, AUTHCH, p, magic, limits),
            Message::Createstrm(p) => write_with_payload(writer, CREATESTRM, p, magic, limits),
            Message::Streamack(p) => write_with_payload(writer, STREAMACK, p, magic, limits),
            Message::Cmpctblock(p) => write_with_payload(writer, CMPCTBLOCK, p, magic, limits),
            Message::Getblocktxn(p) => write_with_payload(writer, GETBLOCKTXN, p, magic, limits),
            Message::Blocktxn(p) => write_with_payload(writer, BLOCKTXN, p, magic, limits),
            Message::SendAddrV2 => write_without_payload(writer, SENDADDRV2, magic),
            Message::Authresp(p) => write_with_payload(writer, AUTHRESP, p, magic, limits),
            Message::Revokemid(p) => write_with_payload(writer, REVOKEMID, p, magic, limits),
            Message::GetHdrsEn(p) => write_with_payload(writer, GETHDRSEN, p, magic, limits),
            Message::SendHdrsEn => write_without_payload(writer, SENDHDRSEN, magic),
            Message::HdrsEn(p) => write_with_payload(writer, HDRSEN, p, magic, limits),
            Message::Dsdetected(p) => write_with_payload(writer, DSDETECTED, p, magic, limits),
            Message::Datareftx(p) => write_with_payload(writer, DATAREFTX, p, magic, limits),
        }
    }
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Message::Addr(p) => f.write_str(&format!("{p:#?}")),
            Message::AddrV2(p) => f.write_str(&format!("{p:#?}")),
            Message::Block(p) => f.write_str(&format!("{p:#?}")),
            Message::FeeFilter(p) => f.write_str(&format!("{p:#?}")),
            Message::FilterAdd(p) => f.write_str(&format!("{p:#?}")),
            Message::FilterClear => f.write_str("FilterClear"),
            Message::FilterLoad(p) => f.write_str(&format!("{p:#?}")),
            Message::GetAddr => f.write_str("GetAddr"),
            Message::GetBlocks(p) => f
                .debug_struct("GetBlocks")
                .field("version", &p.version)
                .field("block_locator_hashes", &p.block_locator_hashes)
                .field("hash_stop", &p.hash_stop)
                .finish(),
            Message::GetData(p) => f.debug_struct("GetData").field("inv", &p).finish(),
            Message::GetHeaders(p) => f
                .debug_struct("GetHeaders")
                .field("version", &p.version)
                .field("block_locator_hashes", &p.block_locator_hashes)
                .field("hash_stop", &p.hash_stop)
                .finish(),
            Message::Headers(p) => f.write_str(&format!("{p:#?}")),
            Message::Inv(p) => f.write_str(&format!("{p:#?}")),
            Message::Mempool => f.write_str("Mempool"),
            Message::MerkleBlock(p) => f.write_str(&format!("{p:#?}")),
            Message::NotFound(p) => f.debug_struct("NotFound").field("inv", &p).finish(),
            Message::Other(p) => f.write_str(&format!("{p:#?}")),
            Message::Partial(h) => f.write_str(&format!("Partial {h:#?}")),
            Message::Ping(p) => f.write_str(&format!("{p:#?}")),
            Message::Pong(p) => f.debug_struct("Pong").field("nonce", &p.nonce).finish(),
            Message::Reject(p) => f.write_str(&format!("{p:#?}")),
            Message::SendHeaders => f.write_str("SendHeaders"),
            Message::SendCmpct(p) => f.write_str(&format!("{p:#?}")),
            Message::Tx(p) => f.write_str(&format!("{p:#?}")),
            Message::Verack => f.write_str("Verack"),
            Message::Version(p) => f.write_str(&format!("{p:#?}")),
            // New messages
            Message::Protoconf(p) => f.write_str(&format!("{p:#?}")),
            Message::Authch(p) => f.write_str(&format!("{p:#?}")),
            Message::Createstrm(p) => f.write_str(&format!("{p:#?}")),
            Message::Streamack(p) => f.write_str(&format!("{p:#?}")),
            Message::Cmpctblock(p) => f.write_str(&format!("{p:#?}")),
            Message::Getblocktxn(p) => f.write_str(&format!("{p:#?}")),
            Message::Blocktxn(p) => f.write_str(&format!("{p:#?}")),
            Message::SendAddrV2 => f.write_str("SendAddrV2"),
            Message::Authresp(p) => f.write_str(&format!("{p:#?}")),
            Message::Revokemid(p) => f.write_str(&format!("{p:#?}")),
            Message::GetHdrsEn(p) => f
                .debug_struct("GetHdrsEn")
                .field("version", &p.version)
                .field("block_locator_hashes", &p.block_locator_hashes)
                .field("hash_stop", &p.hash_stop)
                .finish(),
            Message::SendHdrsEn => f.write_str("SendHdrsEn"),
            Message::HdrsEn(p) => f.write_str(&format!("{p:#?}")),
            Message::Dsdetected(p) => f.write_str(&format!("{p:#?}")),
            Message::Datareftx(p) => f.write_str(&format!("{p:#?}")),
        }
    }
}

fn write_without_payload(
    writer: &mut dyn Write,
    command: [u8; 12],
    magic: [u8; 4],
) -> io::Result<()> {
    let header = MessageHeader {
        magic,
        command,
        payload_size: 0,
        checksum: NO_CHECKSUM,
        extended: None,
    };
    header.write(writer)
}

/// How large a message its receiver accepts, for
/// [`Message::write_with_limits`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendLimits {
    /// The receiver's limit for commands without a limit of their own: what
    /// its `protoconf` advertised as `max_recv_payload_length`. Commands
    /// with their own limit (see [`MessageHeader::max_payload_size`]) keep
    /// it, as the node applies its advertised limit only to those without.
    pub max_payload_size: u32,
    /// Whether the receiver reads `extmsg`, which a payload over `u32::MAX`
    /// bytes needs: true when its version is at least
    /// [`EXTENDED_PAYLOAD_VERSION`](crate::messages::EXTENDED_PAYLOAD_VERSION)
    pub extended: bool,
}

impl Default for SendLimits {
    /// [`MAX_PAYLOAD_SIZE`], and `extmsg` allowed
    fn default() -> Self {
        SendLimits {
            max_payload_size: MAX_PAYLOAD_SIZE,
            extended: true,
        }
    }
}

fn write_with_payload<T: Serializable<T>>(
    writer: &mut dyn Write,
    command: [u8; 12],
    payload: &dyn Payload<T>,
    magic: [u8; 4],
    limits: &SendLimits,
) -> io::Result<()> {
    // Refuse a payload the receiver would refuse: the node bans a peer whose
    // header declares more than the command's limit (`CNetMessage::Read`).
    // Check the declared size before serialising, so an oversized payload
    // is refused without first being built in memory. Nothing is written to
    // `writer` when the payload is refused. Block-like commands, `hdrsen`
    // included as the node counts it, are not limited when sent: the
    // receive limits guard what a peer can make chain-gang buffer, and the
    // node's maximum block size is unlimited by default.
    let mut max = match command {
        commands::BLOCK | commands::CMPCTBLOCK | commands::BLOCKTXN | commands::HDRSEN => u64::MAX,
        _ => MessageHeader {
            magic,
            command,
            ..Default::default()
        }
        .max_payload_len(limits.max_payload_size),
    };
    if !limits.extended {
        max = max.min(u64::from(u32::MAX));
    }
    let too_big = |size: usize| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "payload of {size} bytes is over the {max}-byte limit for {}",
                String::from_utf8_lossy(&command).trim_end_matches('\0')
            ),
        )
    };
    let checked = |size: usize| match u64::try_from(size) {
        Ok(size) if size <= max => Ok(size),
        _ => Err(too_big(size)),
    };
    checked(payload.size())?;
    // size() is only a hint: the buffer grows with the bytes written
    let mut bytes = Vec::with_capacity(payload.size().min(MAX_WRITE_RESERVE));
    payload.write(&mut bytes)?;
    // The header describes the bytes actually sent, so it agrees with the
    // checksum even if size() is wrong.
    let payload_size = checked(bytes.len())?;
    let header = header_for(magic, command, payload_size, || {
        let hash = Sha256::digest(Sha256::digest(&bytes));
        [hash[0], hash[1], hash[2], hash[3]]
    });
    header.write(writer)?;
    writer.write_all(&bytes)
}

/// The most bytes reserved up front for a payload being written
const MAX_WRITE_RESERVE: usize = 64 * 1024 * 1024;

/// The header for a payload of `payload_size` bytes: a basic header with its
/// checksum, or over `u32::MAX` bytes an `extmsg` header, as the node's
/// `CMessageHeader` writes one, with no checksum
fn header_for(
    magic: [u8; 4],
    command: [u8; 12],
    payload_size: u64,
    checksum: impl FnOnce() -> [u8; 4],
) -> MessageHeader {
    match u32::try_from(payload_size) {
        Ok(payload_size) => MessageHeader {
            magic,
            command,
            payload_size,
            checksum: checksum(),
            extended: None,
        },
        Err(_) => MessageHeader {
            magic,
            command: commands::EXTMSG,
            payload_size: u32::MAX,
            checksum: [0; 4],
            extended: Some(ExtendedMessageHeader {
                command,
                payload_size,
            }),
        },
    }
}

/// Message payload that is writable to bytes
pub trait Payload<T>: Serializable<T> + fmt::Debug {
    /// Returns the size of the payload in bytes when serialized
    fn size(&self) -> usize;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::addr::{Bip155, NodeAddrExV2};
    use crate::messages::block_header::BlockHeader;

    use crate::messages::inv_vect::{InvVect, INV_VECT_TX};
    use crate::messages::node_addr::NodeAddr;
    use crate::messages::node_addr_ex::NodeAddrEx;
    use crate::messages::out_point::OutPoint;
    use crate::messages::tx_in::TxIn;
    use crate::messages::tx_out::TxOut;
    use crate::messages::version::MIN_SUPPORTED_PROTOCOL_VERSION;
    use crate::messages::REJECT_INVALID;
    use crate::script::Script;
    use crate::util::{secs_since, BloomFilter, Hash256};
    use std::io::Cursor;
    use std::net::Ipv6Addr;
    use std::time::UNIX_EPOCH;

    /// Every message's checksum is checked, an empty payload's included, as
    /// the node does (#316). Before, the commands with no payload, and
    /// unknown commands with an empty one, were read whatever their checksum.
    #[test]
    fn an_empty_payload_has_its_checksum_checked() {
        for command in [
            commands::FILTERCLEAR,
            commands::GETADDR,
            commands::MEMPOOL,
            commands::SENDHEADERS,
            commands::VERACK,
            commands::SENDADDRV2,
            commands::SENDHDRSEN,
            *b"unknowncmd\0\0",
        ] {
            let mut header = MessageHeader {
                magic: [0; 4],
                command,
                payload_size: 0,
                checksum: NO_CHECKSUM,
                extended: None,
            };
            assert!(Message::from_payload(&header, vec![]).is_ok());
            header.checksum = [0; 4];
            match Message::from_payload(&header, vec![]) {
                Err(ChainGangError::BadData(m)) => assert!(m.contains("checksum"), "{m}"),
                other => panic!("expected a bad checksum, got {other:?}"),
            }
        }
    }

    /// The node's values (`protocol.h`, `protocol.cpp`), as literals so that
    /// a change to a constant is not followed by the tests built from it
    #[test]
    fn size_limits_are_the_nodes() {
        assert_eq!(MAX_PROTOCONF_PAYLOAD_SIZE, 1_048_576);
        assert_eq!(MAX_BLOCK_PAYLOAD_SIZE, u32::MAX as u64);
        assert_eq!(MAX_BLOCK_PAYLOAD_SIZE, 4_294_967_295);
    }

    #[test]
    fn from_payload_rejects_a_payload_on_a_payloadless_command() {
        for command in [
            commands::FILTERCLEAR,
            commands::GETADDR,
            commands::MEMPOOL,
            commands::SENDHEADERS,
            commands::VERACK,
            commands::SENDADDRV2,
        ] {
            let header = MessageHeader {
                magic: [0; 4],
                command,
                payload_size: 1,
                checksum: [0; 4],
                extended: None,
            };
            match Message::from_payload(&header, vec![0]) {
                Err(ChainGangError::BadData(m)) => assert_eq!(m, "Bad payload"),
                other => panic!("expected Bad payload, got {other:?}"),
            }
        }
    }

    #[test]
    fn write_read() {
        let magic = [7, 8, 9, 0];

        // Addr
        let mut v = Vec::new();
        let a = NodeAddrEx {
            last_connected_time: 700,
            addr: NodeAddr {
                services: 900,
                ip: Ipv6Addr::from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 9, 8, 7, 6, 5]),
                port: 4000,
            },
        };
        let p = Addr { addrs: vec![a] };
        let m = Message::Addr(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // AddrV2
        let mut v = Vec::new();
        let a = NodeAddrExV2 {
            last_connected_time: 700,
            services: 900,
            bip_address: Bip155::IPV6(Ipv6Addr::from([
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 9, 8, 7, 6, 5,
            ])),
            port: 4000,
        };
        let p = AddrV2 { addrs: vec![a] };
        let m = Message::AddrV2(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Block
        let mut v = Vec::new();
        let p = Block {
            header: BlockHeader {
                version: 0x00000001,
                prev_hash: Hash256::decode(
                    "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
                )
                .unwrap(),
                merkle_root: Hash256::decode(
                    "2b12fcf1b09288fcaff797d71e950e71ae42b91e8bdb2304758dfcffc2b620e3",
                )
                .unwrap(),
                timestamp: 0x4dd7f5c7,
                bits: 0x1a44b9f2,
                nonce: 0x9546a142,
            },
            txns: vec![
                Tx {
                    version: 0x44556677,
                    inputs: vec![TxIn {
                        prev_output: OutPoint {
                            hash: Hash256([5; 32]),
                            index: 3,
                        },
                        unlock_script: Script(vec![5; 5]),
                        sequence: 2,
                    }],
                    outputs: vec![TxOut {
                        satoshis: 42,
                        lock_script: Script(vec![9; 21]),
                    }],
                    lock_time: 0x12ff34aa,
                },
                Tx {
                    version: 0x99881122,
                    inputs: vec![TxIn {
                        prev_output: OutPoint {
                            hash: Hash256([6; 32]),
                            index: 4,
                        },
                        unlock_script: Script(vec![4; 4]),
                        sequence: 3,
                    }],
                    outputs: vec![TxOut {
                        satoshis: 43,
                        lock_script: Script(vec![10; 22]),
                    }],
                    lock_time: 0x44550011,
                },
            ],
        };
        let m = Message::Block(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // FeeFilter
        let mut v = Vec::new();
        let p = FeeFilter { minfee: 1234 };
        let m = Message::FeeFilter(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // FilterAdd
        let mut v = Vec::new();
        let p = FilterAdd { data: vec![15; 45] };
        let m = Message::FilterAdd(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // FilterClear
        let mut v = Vec::new();
        let m = Message::FilterClear;
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // FilterLoad
        let mut v = Vec::new();
        let p = FilterLoad {
            bloom_filter: BloomFilter {
                filter: vec![1, 2, 3],
                num_hash_funcs: 2,
                tweak: 1,
            },
            flags: 0,
        };
        let m = Message::FilterLoad(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // GetAddr
        let mut v = Vec::new();
        let m = Message::GetAddr;
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // GetBlocks
        let mut v = Vec::new();
        let p = BlockLocator {
            version: 567,
            block_locator_hashes: vec![Hash256([3; 32]), Hash256([4; 32])],
            hash_stop: Hash256([6; 32]),
        };
        let m = Message::GetBlocks(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // GetData
        let mut v = Vec::new();
        let p = Inv {
            objects: vec![InvVect {
                obj_type: INV_VECT_TX,
                hash: Hash256([0; 32]),
            }],
        };
        let m = Message::GetData(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // GetHeaders
        let mut v = Vec::new();
        let p = BlockLocator {
            version: 345,
            block_locator_hashes: vec![Hash256([1; 32]), Hash256([2; 32])],
            hash_stop: Hash256([3; 32]),
        };
        let m = Message::GetHeaders(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Headers
        let mut v = Vec::new();
        let p = Headers {
            headers: vec![BlockHeader {
                ..Default::default()
            }],
        };
        let m = Message::Headers(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Mempool
        let mut v = Vec::new();
        let m = Message::Mempool;
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // MerkleBlock
        let mut v = Vec::new();
        let p = MerkleBlock {
            header: BlockHeader {
                version: 12345,
                prev_hash: Hash256::decode(
                    "7766009988776600998877660099887766009988776600998877660099887766",
                )
                .unwrap(),
                merkle_root: Hash256::decode(
                    "2211554433221155443322115544332211554433221155443322115544332211",
                )
                .unwrap(),
                timestamp: 66,
                bits: 4488,
                nonce: 9999,
            },
            total_transactions: 14,
            hashes: vec![Hash256([1; 32]), Hash256([3; 32]), Hash256([5; 32])],
            flags: vec![24, 125, 199],
        };
        let m = Message::MerkleBlock(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // NotFound
        let mut v = Vec::new();
        let p = Inv {
            objects: vec![InvVect {
                obj_type: INV_VECT_TX,
                hash: Hash256([0; 32]),
            }],
        };
        let m = Message::NotFound(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Inv
        let mut v = Vec::new();
        let p = Inv {
            objects: vec![InvVect {
                obj_type: INV_VECT_TX,
                hash: Hash256([0; 32]),
            }],
        };
        let m = Message::Inv(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Ping
        let mut v = Vec::new();
        let p = Ping { nonce: 7890 };
        let m = Message::Ping(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Pong
        let mut v = Vec::new();
        let p = Ping { nonce: 7890 };
        let m = Message::Pong(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Reject
        let mut v = Vec::new();
        let p = Reject {
            message: "getaddr\0\0\0\0\0".to_string(),
            code: REJECT_INVALID,
            reason: "womp womp".to_string(),
            data: vec![],
        };
        let m = Message::Reject(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // SendHeaders
        let mut v = Vec::new();
        let m = Message::SendHeaders;
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // SendCmpct
        let mut v = Vec::new();
        let p = SendCmpct {
            enable: 1,
            version: 1,
        };
        let m = Message::SendCmpct(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Tx
        let mut v = Vec::new();
        let p = Tx {
            version: 0x44556677,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([5; 32]),
                    index: 3,
                },
                unlock_script: Script(vec![7; 7]),
                sequence: 2,
            }],
            outputs: vec![TxOut {
                satoshis: 42,
                lock_script: Script(vec![8; 8]),
            }],
            lock_time: 0x12ff34aa,
        };
        let m = Message::Tx(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Verack
        let mut v = Vec::new();
        let m = Message::Verack;
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Version
        let mut v = Vec::new();
        let p = Version {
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
        let m = Message::Version(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Protoconf
        let mut v = Vec::new();
        let p = Protoconf {
            number_of_fields: 2,
            max_recv_payload_length: 2097152,
            stream_policies: Some("BlockPriority,Default".to_string()),
        };
        let m = Message::Protoconf(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);

        // Authch
        let mut v: Vec<u8> = Vec::new();
        let payload: Vec<u8> = "hello world".to_owned().into_bytes();
        let p = Authch {
            version: 0x01,
            message_length: payload.len() as u32,
            message: payload,
        };
        let m = Message::Authch(p);
        m.write(&mut v, magic).unwrap();
        assert!(Message::read(&mut Cursor::new(&v), magic).unwrap() == m);
    }

    #[test]
    #[should_panic]
    fn write_other_errors() {
        let mut v = Vec::new();
        let m = Message::Other("Unknown message".to_string());
        m.write(&mut v, [7, 8, 9, 0]).unwrap();
    }

    #[test]
    fn read_other() {
        let magic = [7, 8, 9, 0];
        let command = *b"unknowncmd\0\0";
        let header = MessageHeader {
            magic,
            command,
            payload_size: 0,
            checksum: NO_CHECKSUM,
            extended: None,
        };
        let mut v = Vec::new();
        header.write(&mut v).unwrap();
        let mut cursor = Cursor::new(&v);
        let m = Message::read(&mut cursor, magic).unwrap();
        if let Message::Other(_) = m {
            // Success
        } else {
            panic!("expected Message::Other for an unknown command");
        }
    }

    /// A payload that claims a size without holding the bytes.
    #[derive(Debug)]
    struct Oversized(usize);

    impl Serializable<Oversized> for Oversized {
        fn read(_: &mut dyn Read) -> Result<Oversized, ChainGangError> {
            unreachable!()
        }
        fn write(&self, _: &mut dyn Write) -> io::Result<()> {
            panic!("an oversized payload must be refused before it is serialized")
        }
    }

    impl Payload<Oversized> for Oversized {
        fn size(&self) -> usize {
            self.0
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn without_extmsg_write_refuses_a_payload_size_that_does_not_fit_in_u32() {
        let limits = SendLimits {
            extended: false,
            ..SendLimits::default()
        };
        for size in [u32::MAX as usize + 1, usize::MAX] {
            let mut v = Vec::new();
            let err =
                write_with_payload(&mut v, commands::BLOCK, &Oversized(size), [0; 4], &limits)
                    .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(v.is_empty(), "no header may be written");
        }
    }

    #[test]
    fn write_refuses_a_payload_over_its_commands_limit() {
        for (command, max) in [
            (commands::TX, MAX_TX_PAYLOAD_SIZE),
            (commands::GETBLOCKTXN, MAX_GETBLOCKTXN_PAYLOAD_SIZE),
            (commands::PING, MAX_PAYLOAD_SIZE),
            (commands::INV, MAX_PAYLOAD_SIZE),
        ] {
            let mut v = Vec::new();
            let size = max as usize + 1;
            let err = write_with_payload(
                &mut v,
                command,
                &Oversized(size),
                [0; 4],
                &SendLimits::default(),
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains(&format!("{max}-byte limit")),
                "{err}"
            );
            assert!(v.is_empty(), "no header may be written");
        }
    }

    #[test]
    fn write_sends_a_payload_at_its_commands_limit() {
        let p = Counted {
            bytes: vec![0; MAX_PAYLOAD_SIZE as usize],
            claimed: MAX_PAYLOAD_SIZE as usize,
            writes: std::cell::Cell::new(0),
        };
        let mut v = Vec::new();
        write_with_payload(&mut v, commands::PING, &p, [0; 4], &SendLimits::default()).unwrap();
        let h = MessageHeader::read(&mut Cursor::new(&v)).unwrap();
        assert_eq!(h.payload_size, MAX_PAYLOAD_SIZE);
    }

    #[test]
    fn write_refuses_serialised_bytes_over_the_limit_whatever_size_claims() {
        // size() understates the payload: the check on the bytes produced
        // must still refuse it, before anything is written.
        let p = Counted {
            bytes: vec![0; MAX_PAYLOAD_SIZE as usize + 1],
            claimed: 5,
            writes: std::cell::Cell::new(0),
        };
        let mut v = Vec::new();
        let err = write_with_payload(&mut v, commands::PING, &p, [0; 4], &SendLimits::default())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(v.is_empty(), "no header may be written");
    }

    /// A payload that records how often it is serialised, and whose size()
    /// may disagree with what it writes.
    #[derive(Debug)]
    struct Counted {
        bytes: Vec<u8>,
        claimed: usize,
        writes: std::cell::Cell<usize>,
    }

    impl Serializable<Counted> for Counted {
        fn read(_: &mut dyn Read) -> Result<Counted, ChainGangError> {
            unreachable!()
        }
        fn write(&self, w: &mut dyn Write) -> io::Result<()> {
            self.writes.set(self.writes.get() + 1);
            w.write_all(&self.bytes)
        }
    }

    impl Payload<Counted> for Counted {
        fn size(&self) -> usize {
            self.claimed
        }
    }

    #[test]
    fn write_serialises_the_payload_once_and_describes_the_bytes_sent() {
        for claimed in [5, 3, 9] {
            let p = Counted {
                bytes: vec![1, 2, 3, 4, 5],
                claimed,
                writes: std::cell::Cell::new(0),
            };
            let mut v = Vec::new();
            write_with_payload(&mut v, commands::PING, &p, [0; 4], &SendLimits::default()).unwrap();
            assert_eq!(p.writes.get(), 1);
            let h = MessageHeader::read(&mut Cursor::new(&v)).unwrap();
            assert_eq!(h.payload_size, 5, "claimed {claimed}");
            assert_eq!(&v[MessageHeader::SIZE..], &[1, 2, 3, 4, 5]);
            assert_eq!(
                h.payload(&mut Cursor::new(&v[MessageHeader::SIZE..]))
                    .unwrap(),
                vec![1, 2, 3, 4, 5]
            );
        }
    }
}

/// Protocol 70016 and the BSV commands added for #314
#[cfg(test)]
mod tests_314 {
    use super::*;
    use crate::messages::block_locator::NO_HASH_STOP;
    use crate::util::Hash256;

    const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];

    fn checksum(payload: &[u8]) -> [u8; 4] {
        let h = Sha256::digest(Sha256::digest(payload));
        [h[0], h[1], h[2], h[3]]
    }

    /// The BSV-only names in the node's `NetMsgType` (`src/protocol.cpp`,
    /// bitcoin-sv v1.2.3), NUL-padded to 12 bytes as on the wire
    #[test]
    fn bsv_commands_are_the_nodes() {
        for (command, node) in [
            (commands::GETHDRSEN, "gethdrsen"),
            (commands::HDRSEN, "hdrsen"),
            (commands::SENDHDRSEN, "sendhdrsen"),
            (commands::DSDETECTED, "dsdetected"),
            (commands::EXTMSG, "extmsg"),
            (commands::REVOKEMID, "revokemid"),
            (commands::AUTHRESP, "authresp"),
            (commands::DATAREFTX, "datareftx"),
        ] {
            let mut wire = [0u8; 12];
            wire[..node.len()].copy_from_slice(node.as_bytes());
            assert_eq!(command, wire, "{node}");
        }
    }

    /// A message as an extmsg carries it: the real command and size in the
    /// extended fields, and no checksum
    fn extmsg(command: [u8; 12], payload: &[u8]) -> Vec<u8> {
        let header = MessageHeader {
            magic: MAGIC,
            command: commands::EXTMSG,
            payload_size: u32::MAX,
            checksum: [0; 4],
            extended: Some(ExtendedMessageHeader {
                command,
                payload_size: payload.len() as u64,
            }),
        };
        let mut v = Vec::new();
        header.write(&mut v).unwrap();
        assert_eq!(v.len(), MessageHeader::EXTENDED_SIZE);
        v.extend(payload);
        v
    }

    fn round_trip(m: Message) {
        let mut v = Vec::new();
        m.write(&mut v, MAGIC).unwrap();
        assert_eq!(Message::read(&mut Cursor::new(&v), MAGIC).unwrap(), m);
    }

    #[test]
    fn an_extmsg_is_read_as_the_message_it_carries() {
        // The node accepts an extmsg of any size, and checks no checksum
        let v = extmsg(commands::PING, &7u64.to_le_bytes());
        assert_eq!(
            Message::read(&mut Cursor::new(&v), MAGIC).unwrap(),
            Message::Ping(Ping { nonce: 7 })
        );
        let header = MessageHeader::read(&mut Cursor::new(&v)).unwrap();
        assert_eq!(header.message_command(), commands::PING);
        assert_eq!(header.payload_len(), 8);
        assert_eq!(header.size(), MessageHeader::EXTENDED_SIZE);
        // A command that carries no payload still must declare none
        let v = extmsg(commands::VERACK, &[0]);
        assert!(Message::read(&mut Cursor::new(&v), MAGIC).is_err());
        let v = extmsg(commands::VERACK, &[]);
        assert_eq!(
            Message::read(&mut Cursor::new(&v), MAGIC).unwrap(),
            Message::Verack
        );
    }

    #[test]
    fn an_extmsg_is_limited_by_the_command_it_carries() {
        let h = |command, payload_size| MessageHeader {
            magic: MAGIC,
            command: commands::EXTMSG,
            payload_size: u32::MAX,
            checksum: [0; 4],
            extended: Some(ExtendedMessageHeader {
                command,
                payload_size,
            }),
        };
        // Block-like commands: up to MAX_BLOCK_PAYLOAD_SIZE, so a peer
        // cannot make chain-gang buffer without limit
        for command in [commands::BLOCK, commands::CMPCTBLOCK, commands::BLOCKTXN] {
            h(command, MAX_BLOCK_PAYLOAD_SIZE)
                .validate(MAGIC, MAX_PAYLOAD_SIZE)
                .unwrap();
            assert!(h(command, MAX_BLOCK_PAYLOAD_SIZE + 1)
                .validate(MAGIC, MAX_PAYLOAD_SIZE)
                .is_err());
            assert!(h(command, u64::MAX)
                .validate(MAGIC, MAX_PAYLOAD_SIZE)
                .is_err());
        }
        // Any command starting with extmsg is extended, as in the node
        let mut odd = commands::EXTMSG;
        odd[6] = b'x';
        let mut v = Vec::new();
        MessageHeader {
            command: odd,
            ..h(commands::PING, 8)
        }
        .write(&mut v)
        .unwrap();
        let read = MessageHeader::read(&mut Cursor::new(&v)).unwrap();
        assert_eq!(read.message_command(), commands::PING);
        assert_eq!(read.payload_len(), 8);
        // Everything else keeps its limit
        h(commands::TX, u64::from(MAX_TX_PAYLOAD_SIZE))
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .unwrap();
        assert!(h(commands::TX, u64::from(MAX_TX_PAYLOAD_SIZE) + 1)
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .is_err());
        assert!(h(commands::PING, u64::from(MAX_PAYLOAD_SIZE) + 1)
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .is_err());
        // Including an extmsg inside an extmsg
        assert!(h(commands::EXTMSG, u64::from(MAX_PAYLOAD_SIZE) + 1)
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .is_err());
    }

    #[test]
    fn an_extmsg_header_is_written_only_over_u32_max() {
        let basic = header_for(MAGIC, commands::BLOCK, u64::from(u32::MAX), || [1, 2, 3, 4]);
        assert_eq!(basic.command, commands::BLOCK);
        assert_eq!(basic.payload_size, u32::MAX);
        assert_eq!(basic.checksum, [1, 2, 3, 4]);
        assert_eq!(basic.extended, None);

        let size = u64::from(u32::MAX) + 1;
        let ext = header_for(MAGIC, commands::BLOCK, size, || {
            panic!("an extmsg has no checksum")
        });
        let mut v = Vec::new();
        ext.write(&mut v).unwrap();
        // As the node writes it: extmsg, a u32::MAX size, a zero checksum,
        // then the command and the 64-bit size
        let mut expected = MAGIC.to_vec();
        expected.extend(b"extmsg\0\0\0\0\0\0");
        expected.extend(u32::MAX.to_le_bytes());
        expected.extend([0; 4]);
        expected.extend(b"block\0\0\0\0\0\0\0");
        expected.extend(size.to_le_bytes());
        assert_eq!(v, expected);
        let back = MessageHeader::read(&mut Cursor::new(&v)).unwrap();
        assert_eq!(back, ext);
        assert_eq!(back.payload_len(), size);
        assert_eq!(back.message_command(), commands::BLOCK);
    }

    /// A payload that claims a size without holding the bytes
    #[derive(Debug)]
    struct Claims(usize);

    impl Serializable<Claims> for Claims {
        fn read(_: &mut dyn Read) -> Result<Claims, ChainGangError> {
            unreachable!()
        }
        fn write(&self, w: &mut dyn Write) -> io::Result<()> {
            // Write a few bytes, so a payload it is not refused for is cheap
            w.write_all(&[0; 8])
        }
    }

    impl Payload<Claims> for Claims {
        fn size(&self) -> usize {
            self.0
        }
    }

    #[test]
    fn send_limits_apply_the_receivers_limit_to_commands_without_their_own() {
        let limits = SendLimits {
            max_payload_size: 2_000_000,
            extended: true,
        };
        let write = |command, size| {
            let mut v = Vec::new();
            let r = write_with_payload(&mut v, command, &Claims(size), MAGIC, &limits);
            (r, v)
        };
        // Over the receiver's limit: refused, and nothing written
        let (r, v) = write(commands::PING, 2_000_001);
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert!(v.is_empty());
        // At it: sent
        let (r, v) = write(commands::PING, 2_000_000);
        r.unwrap();
        assert!(!v.is_empty());
        // Commands with a limit of their own keep it
        write(commands::TX, MAX_TX_PAYLOAD_SIZE as usize).0.unwrap();
        assert!(write(commands::TX, MAX_TX_PAYLOAD_SIZE as usize + 1)
            .0
            .is_err());
        assert!(
            write(commands::PROTOCONF, MAX_PROTOCONF_PAYLOAD_SIZE as usize + 1)
                .0
                .is_err()
        );
        // A block over u32::MAX needs extmsg
        #[cfg(target_pointer_width = "64")]
        {
            write(commands::BLOCK, u32::MAX as usize + 1).0.unwrap();
            let without = SendLimits {
                extended: false,
                ..limits
            };
            let mut v = Vec::new();
            let r = write_with_payload(
                &mut v,
                commands::BLOCK,
                &Claims(u32::MAX as usize + 1),
                MAGIC,
                &without,
            );
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn a_protoconf_is_limited_to_1_mib() {
        let header = |payload_size| MessageHeader {
            magic: MAGIC,
            command: commands::PROTOCONF,
            payload_size,
            checksum: [0; 4],
            extended: None,
        };
        header(MAX_PROTOCONF_PAYLOAD_SIZE)
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .unwrap();
        assert!(header(MAX_PROTOCONF_PAYLOAD_SIZE + 1)
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .is_err());
    }

    #[test]
    fn a_protoconf_is_read_as_the_node_reads_it() {
        let read = |payload: &[u8]| {
            let header = MessageHeader {
                magic: MAGIC,
                command: commands::PROTOCONF,
                payload_size: payload.len() as u32,
                checksum: checksum(payload),
                extended: None,
            };
            Message::from_payload(&header, payload.to_vec())
        };
        // No fields
        assert!(read(&[0, 0, 0, 0x20, 0]).is_err());
        // One field, and a later node's three
        assert!(matches!(
            read(&[1, 0, 0, 0x20, 0]),
            Ok(Message::Protoconf(Protoconf {
                number_of_fields: 1,
                stream_policies: None,
                ..
            }))
        ));
        let mut three = vec![3, 0, 0, 0x20, 0, 7];
        three.extend(b"Default");
        three.extend([0xab; 9]);
        assert!(matches!(
            read(&three),
            Ok(Message::Protoconf(Protoconf {
                number_of_fields: 3,
                ..
            }))
        ));
        // Under the 1 MiB minimum
        assert!(read(&[1, 0xff, 0xff, 0x0f, 0]).is_err());
    }

    #[test]
    fn the_new_commands_round_trip() {
        round_trip(Message::SendHdrsEn);
        round_trip(Message::GetHdrsEn(BlockLocator {
            version: 70016,
            block_locator_hashes: vec![Hash256([1; 32]), Hash256([2; 32])],
            hash_stop: NO_HASH_STOP,
        }));
        round_trip(Message::Authresp(Authresp {
            public_key: vec![2; 33],
            client_nonce: 99,
            signature: vec![0x30; 71],
        }));
        let mut g = [0u8; 33];
        g.copy_from_slice(
            &hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
        );
        round_trip(Message::Revokemid(Revokemid {
            version: 0,
            revocation_key: g,
            miner_id: g,
            revocation_message: g,
            sig1: vec![1; 70],
            sig2: vec![2; 71],
        }));
    }

    #[test]
    fn the_new_commands_are_checked_as_they_are_read() {
        let message = |command: [u8; 12], payload: &[u8]| {
            let header = MessageHeader {
                magic: MAGIC,
                command,
                payload_size: payload.len() as u32,
                checksum: checksum(payload),
                extended: None,
            };
            Message::from_payload(&header, payload.to_vec())
        };
        // sendhdrsen has no payload
        assert!(message(commands::SENDHDRSEN, &[0]).is_err());
        // An authresp signature shorter than the node accepts
        let short = Authresp {
            public_key: vec![2; 33],
            client_nonce: 1,
            signature: vec![0x30; 0x45],
        };
        let mut v = Vec::new();
        short.write(&mut v).unwrap();
        assert!(message(commands::AUTHRESP, &v).is_err());
        // A revokemid of another version
        assert!(message(commands::REVOKEMID, &[1, 0, 0, 0]).is_err());
        // A bad checksum
        let header = MessageHeader {
            magic: MAGIC,
            command: commands::GETHDRSEN,
            payload_size: 4,
            checksum: [0; 4],
            extended: None,
        };
        assert!(Message::from_payload(&header, vec![0; 4]).is_err());
    }

    #[test]
    fn hdrsen_dsdetected_and_datareftx_are_read() {
        use crate::messages::datareftx::tests::datareftx;
        use crate::messages::dsdetected::tests::dsdetected;
        use crate::messages::hdrsen::tests::hdrsen;
        round_trip(Message::HdrsEn(hdrsen()));
        round_trip(Message::Dsdetected(dsdetected()));
        round_trip(Message::Datareftx(datareftx()));
    }

    #[test]
    fn a_bad_dsdetected_is_an_error_not_other() {
        use crate::messages::dsdetected::tests::dsdetected;
        let mut m = dsdetected();
        m.blocks.truncate(1);
        let mut payload = Vec::new();
        m.write_unchecked(&mut payload).unwrap();
        let header = MessageHeader {
            magic: MAGIC,
            command: commands::DSDETECTED,
            payload_size: payload.len() as u32,
            checksum: checksum(&payload),
            extended: None,
        };
        assert!(Message::from_payload(&header, payload).is_err());
    }

    #[test]
    fn datareftx_has_the_tx_limit_and_hdrsen_the_default() {
        let header = |command| MessageHeader {
            magic: MAGIC,
            command,
            payload_size: 0,
            checksum: [0; 4],
            extended: None,
        };
        let default_max = 1000;
        assert_eq!(
            header(commands::DATAREFTX).max_payload_size(default_max),
            header(commands::TX).max_payload_size(default_max)
        );
        assert_eq!(
            header(commands::DATAREFTX).max_payload_len(default_max),
            u64::from(MAX_TX_PAYLOAD_SIZE)
        );
        // hdrsen is block-like to the node, but chain-gang never asks for
        // one, so it keeps the default (#339 review)
        assert_eq!(
            header(commands::HDRSEN).max_payload_size(default_max),
            default_max
        );
        assert_eq!(
            header(commands::HDRSEN).max_payload_len(default_max),
            u64::from(default_max)
        );
        assert_eq!(
            header(commands::DSDETECTED).max_payload_size(default_max),
            default_max
        );
        // A received hdrsen may not be larger than the default limit
        let mut h = header(commands::HDRSEN);
        h.payload_size = MAX_PAYLOAD_SIZE;
        assert!(h.validate(MAGIC, MAX_PAYLOAD_SIZE).is_ok());
        h.payload_size = MAX_PAYLOAD_SIZE + 1;
        assert!(h.validate(MAGIC, MAX_PAYLOAD_SIZE).is_err());
        let mut h = header(commands::DSDETECTED);
        h.payload_size = MAX_PAYLOAD_SIZE + 1;
        assert!(h.validate(MAGIC, MAX_PAYLOAD_SIZE).is_err());
    }

    #[test]
    fn an_hdrsen_over_the_receivers_default_limit_is_sent() {
        use crate::messages::hdrsen::tests::hdrsen;
        let m = Message::HdrsEn(hdrsen());
        let limits = SendLimits {
            max_payload_size: 10,
            extended: true,
        };
        let mut v = Vec::new();
        m.write_with_limits(&mut v, MAGIC, &limits).unwrap();
        assert_eq!(Message::read(&mut Cursor::new(&v), MAGIC).unwrap(), m);
        // A dsdetected is held to it
        use crate::messages::dsdetected::tests::dsdetected;
        let m = Message::Dsdetected(dsdetected());
        assert!(m
            .write_with_limits(&mut Vec::new(), MAGIC, &limits)
            .is_err());
    }
}
