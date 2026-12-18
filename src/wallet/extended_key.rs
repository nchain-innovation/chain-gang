use crate::network::Network;
use crate::util::{hash160, sha256d, ChainGangError, Serializable};
use crate::wallet::base58_checksum::{base58_decode_error, CHECKSUM_LEN};
use byteorder::{BigEndian, WriteBytesExt};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;

use k256::elliptic_curve::{ff::PrimeField, PublicKey};
use k256::{FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, Secp256k1, SecretKey};
use std::fmt;
use std::io;
use std::io::{Cursor, Read, Write};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha512 = Hmac<Sha512>;
/// Maximum private key value (exclusive)
const SECP256K1_CURVE_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Index which begins the derived hardened keys
pub const HARDENED_KEY: u32 = 2147483648;

/// Error message when BIP-32 child derivation must skip to the next index.
pub const INVALID_CHILD_KEY_MSG: &str = "Invalid key. Try next index.";

/// "xpub" prefix for public extended keys on mainnet
pub const MAINNET_PUBLIC_EXTENDED_KEY: u32 = 0x0488B21E;
/// "xprv" prefix for private extended keys on mainnet
pub const MAINNET_PRIVATE_EXTENDED_KEY: u32 = 0x0488ADE4;
/// "tpub" prefix for public extended keys on testnet
pub const TESTNET_PUBLIC_EXTENDED_KEY: u32 = 0x043587CF;
/// "tprv" prefix for private extended keys on testnet
pub const TESTNET_PRIVATE_EXTENDED_KEY: u32 = 0x04358394;

/// Public or private key type
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub enum ExtendedKeyType {
    /// Public extended key (`xpub`/`tpub`).
    Public,
    /// Private extended key (`xprv`/`tprv`).
    Private,
}

/// Number of bytes in a serialised extended key, before its Base58Check checksum
pub const EXTENDED_KEY_LEN: usize = 78;

/// A private or public key in an hierarchial deterministic wallet
///
/// The bytes are wiped when the key is dropped. The key is `Clone` but not
/// `Copy`, so each clone is explicit and is wiped when it is dropped. A move
/// or a return copies the bytes and leaves the old place as it was, which no
/// `Drop` can reach. Bytes taken out of it, for example with
/// [`ExtendedKey::private_key`] or `.0`, are the caller's to wipe. See
/// "Not wiped" in `docs/BIP-32.md`.
#[derive(Clone)]
pub struct ExtendedKey(pub [u8; EXTENDED_KEY_LEN]);

impl ExtendedKey {
    /// Creates a new extended public key
    pub fn new_public_key(
        network: Network,
        depth: u8,
        parent_fingerprint: &[u8],
        index: u32,
        chain_code: &[u8],
        public_key: &[u8],
    ) -> Result<ExtendedKey, ChainGangError> {
        if parent_fingerprint.len() != 4 {
            return Err(ChainGangError::BadArgument(
                "Fingerprint must be len 4".to_string(),
            ));
        }
        if chain_code.len() != 32 {
            return Err(ChainGangError::BadArgument(
                "Chain code must be len 32".to_string(),
            ));
        }
        if public_key.len() != 33 {
            return Err(ChainGangError::BadArgument(
                "Public key must be len 33".to_string(),
            ));
        }
        let mut extended_key = ExtendedKey([0; 78]);
        {
            let mut c = Cursor::new(&mut extended_key.0 as &mut [u8]);
            match network {
                Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => c
                    .write_u32::<BigEndian>(MAINNET_PUBLIC_EXTENDED_KEY)
                    .unwrap(),
                Network::BSV_Testnet
                | Network::BSV_STN
                | Network::BSV_Regtest
                | Network::BCH_Testnet
                | Network::BTC_Testnet => c
                    .write_u32::<BigEndian>(TESTNET_PUBLIC_EXTENDED_KEY)
                    .unwrap(),
            }
            c.write_u8(depth).unwrap();
            c.write_all(parent_fingerprint).unwrap();
            c.write_u32::<BigEndian>(index).unwrap();
            c.write_all(chain_code).unwrap();
            c.write_all(public_key).unwrap();
        }
        Ok(extended_key)
    }

    /// Creates a new extended private key
    pub fn new_private_key(
        network: Network,
        depth: u8,
        parent_fingerprint: &[u8],
        index: u32,
        chain_code: &[u8],
        private_key: &[u8],
    ) -> Result<ExtendedKey, ChainGangError> {
        if parent_fingerprint.len() != 4 {
            return Err(ChainGangError::BadArgument(
                "Fingerprint must be len 4".to_string(),
            ));
        }
        if chain_code.len() != 32 {
            return Err(ChainGangError::BadArgument(
                "Chain code must be len 32".to_string(),
            ));
        }
        if private_key.len() != 32 {
            return Err(ChainGangError::BadArgument(
                "Private key must be len 32".to_string(),
            ));
        }
        let mut extended_key = ExtendedKey([0; 78]);
        {
            let mut c = Cursor::new(&mut extended_key.0 as &mut [u8]);
            match network {
                Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => c
                    .write_u32::<BigEndian>(MAINNET_PRIVATE_EXTENDED_KEY)
                    .unwrap(),
                Network::BSV_Testnet
                | Network::BSV_STN
                | Network::BSV_Regtest
                | Network::BTC_Testnet
                | Network::BCH_Testnet => c
                    .write_u32::<BigEndian>(TESTNET_PRIVATE_EXTENDED_KEY)
                    .unwrap(),
            }
            c.write_u8(depth).unwrap();
            c.write_all(parent_fingerprint).unwrap();
            c.write_u32::<BigEndian>(index).unwrap();
            c.write_all(chain_code).unwrap();
            c.write_u8(0).unwrap();
            c.write_all(private_key).unwrap();
        }
        Ok(extended_key)
    }

    /// Gets the extended key version byte prefix
    pub fn version(&self) -> u32 {
        ((self.0[0] as u32) << 24)
            | ((self.0[1] as u32) << 16)
            | ((self.0[2] as u32) << 8)
            | (self.0[3] as u32)
    }

    /// Gets the network from the version bytes: `xpub`/`xprv` give
    /// [`Network::BSV_Mainnet`], and `tpub`/`tprv` give
    /// [`Network::BSV_Testnet`].
    ///
    /// Testnet, STN and regtest share `tpub`/`tprv`, as in the node's
    /// chainparams, so a key for any of them gives `BSV_Testnet`: the format
    /// cannot tell them apart (#317).
    pub fn network(&self) -> Result<Network, ChainGangError> {
        let ver = self.version();
        if ver == MAINNET_PUBLIC_EXTENDED_KEY || ver == MAINNET_PRIVATE_EXTENDED_KEY {
            Ok(Network::BSV_Mainnet)
        } else if ver == TESTNET_PUBLIC_EXTENDED_KEY || ver == TESTNET_PRIVATE_EXTENDED_KEY {
            Ok(Network::BSV_Testnet)
        } else {
            let msg = format!("Unknown extended key version {ver:?}");
            Err(ChainGangError::BadData(msg))
        }
    }

    /// Gets the key type
    pub fn key_type(&self) -> Result<ExtendedKeyType, ChainGangError> {
        let ver = self.version();
        if ver == MAINNET_PUBLIC_EXTENDED_KEY || ver == TESTNET_PUBLIC_EXTENDED_KEY {
            Ok(ExtendedKeyType::Public)
        } else if ver == MAINNET_PRIVATE_EXTENDED_KEY || ver == TESTNET_PRIVATE_EXTENDED_KEY {
            Ok(ExtendedKeyType::Private)
        } else {
            let msg = format!("Unknown extended key version {ver:?}");
            Err(ChainGangError::BadData(msg))
        }
    }

    /// Gets the depth
    pub fn depth(&self) -> u8 {
        self.0[4]
    }

    /// Gets the first 4 bytes of the parent key, or 0 if this is the master key
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        [self.0[5], self.0[6], self.0[7], self.0[8]]
    }

    /// Get the index of this key as derived from the parent
    pub fn index(&self) -> u32 {
        ((self.0[9] as u32) << 24)
            | ((self.0[10] as u32) << 16)
            | ((self.0[11] as u32) << 8)
            | (self.0[12] as u32)
    }

    /// Gets the chain code, wiped when dropped. For a private key it is half
    /// the secret: with it, the private key of any non-hardened child gives
    /// this key's.
    pub fn chain_code(&self) -> Zeroizing<[u8; 32]> {
        let mut chain_code = Zeroizing::new([0; 32]);
        chain_code.clone_from_slice(&self.0[13..45]);
        chain_code
    }

    /// Gets the public key if this is an extended public key
    pub fn public_key(&self) -> Result<[u8; 33], ChainGangError> {
        match self.key_type()? {
            ExtendedKeyType::Public => {
                let mut public_key = [0; 33];
                public_key.clone_from_slice(&self.0[45..]);
                Ok(public_key)
            }
            ExtendedKeyType::Private => {
                let secret_key = SecretKey::from_slice(&self.0[46..])?;
                let public_key = secret_key.public_key();
                let b = public_key.to_sec1_bytes();
                let pk_vec = b.to_vec();
                assert!(pk_vec.len() == 33);
                let bytes: [u8; 33] = pk_vec[..].try_into().unwrap();
                Ok(bytes)
            }
        }
    }

    /// Gets the private key if this is an extended private key, wiped when
    /// dropped
    pub fn private_key(&self) -> Result<Zeroizing<[u8; 32]>, ChainGangError> {
        if self.key_type()? == ExtendedKeyType::Private {
            let mut private_key = Zeroizing::new([0; 32]);
            private_key.clone_from_slice(&self.0[46..]);
            Ok(private_key)
        } else {
            let msg = "Cannot get private key of public extended key";
            Err(ChainGangError::BadData(msg.to_string()))
        }
    }

    /// Gets the fingerprint of the public key hash
    pub fn fingerprint(&self) -> Result<[u8; 4], ChainGangError> {
        let mut fingerprint = [0; 4];
        let public_key_hash = hash160(&self.public_key()?);
        fingerprint.clone_from_slice(&public_key_hash.0[..4]);
        Ok(fingerprint)
    }

    /// Gets the extenced public key for this key
    pub fn extended_public_key(&self) -> Result<ExtendedKey, ChainGangError> {
        match self.key_type()? {
            ExtendedKeyType::Public => Ok(self.clone()),
            ExtendedKeyType::Private => {
                let secret_key = SecretKey::from_slice(&self.0[46..])?;
                let public_key = secret_key.public_key();
                let b = public_key.to_sec1_bytes();
                let public_key = b.to_vec();
                assert!(public_key.len() == 33);

                ExtendedKey::new_public_key(
                    self.network()?,
                    self.depth(),
                    &self.0[5..9],
                    self.index(),
                    &self.0[13..45],
                    &public_key,
                )
            }
        }
    }

    /// Derives an extended child private key from an extended parent private key.
    ///
    /// If the derived key is invalid per BIP-32, increments the child index and retries.
    /// The parent is checked with [`ExtendedKey::validate`] first.
    pub fn derive_private_key(&self, index: u32) -> Result<ExtendedKey, ChainGangError> {
        self.validate()?;
        first_valid_child(index, "private", |idx| {
            self.try_derive_private_key_once(idx)
        })
    }

    fn try_derive_private_key_once(&self, index: u32) -> Result<ExtendedKey, ChainGangError> {
        if self.key_type()? == ExtendedKeyType::Public {
            let msg = "Cannot derive private key from public key";
            return Err(ChainGangError::BadData(msg.to_string()));
        }
        let network = self.network()?;
        if self.depth() == 255 {
            let msg = "Cannot derive extended key. Depth already at max.";
            return Err(ChainGangError::BadData(msg.to_string()));
        }
        let private_key = &self.0[46..];
        let secp_par_secret_key = SecretKey::from_slice(private_key)?;

        let chain_code = &self.0[13..45];
        let mut key = HmacSha512::new_from_slice(chain_code).expect("hmac512 error");

        // IL is the child key's tweak, so the HMAC output is secret
        let hmac: Zeroizing<[u8; 64]> = Zeroizing::new(if index >= HARDENED_KEY {
            let mut v = Zeroizing::new(Vec::<u8>::with_capacity(37));
            v.push(0);
            v.extend_from_slice(private_key);
            v.write_u32::<BigEndian>(index)?;
            key.update(&v);
            key.finalize().into_bytes().into()
        } else {
            let mut v = Vec::<u8>::with_capacity(37);
            let secp_public_key = secp_par_secret_key.public_key();
            let b = secp_public_key.to_sec1_bytes();
            let public_key = b.to_vec();
            assert!(public_key.len() == 33);

            v.extend_from_slice(&public_key);
            v.write_u32::<BigEndian>(index)?;
            key.update(&v);
            key.finalize().into_bytes().into()
        });

        let child_private_key: Zeroizing<[u8; 32]> = Zeroizing::new(
            child_secret_key(&hmac[..32], &secp_par_secret_key)?
                .to_bytes()
                .into(),
        );

        let child_chain_code = &hmac[32..];
        let fingerprint = self.fingerprint()?;

        ExtendedKey::new_private_key(
            network,
            self.depth() + 1,
            &fingerprint,
            index,
            child_chain_code,
            &*child_private_key,
        )
    }

    /// Derives an extended child public key from an extended parent public key.
    ///
    /// If the derived key is invalid per BIP-32, increments the child index and retries.
    /// The parent is checked with [`ExtendedKey::validate`] first.
    pub fn derive_public_key(&self, index: u32) -> Result<ExtendedKey, ChainGangError> {
        self.validate()?;
        first_valid_child(index, "public", |idx| self.try_derive_public_key_once(idx))
    }

    fn try_derive_public_key_once(&self, index: u32) -> Result<ExtendedKey, ChainGangError> {
        if index >= HARDENED_KEY {
            return Err(ChainGangError::BadArgument(
                "i cannot be hardened".to_string(),
            ));
        }
        let network = self.network()?;
        if self.depth() == 255 {
            let msg = "Cannot derive extended key. Depth already at max.";
            return Err(ChainGangError::BadData(msg.to_string()));
        }

        let chain_code = &self.0[13..45];
        let mut key = HmacSha512::new_from_slice(chain_code).expect("hmac512 error");

        let mut v = Vec::<u8>::with_capacity(65);
        let public_key = self.public_key()?;
        v.extend_from_slice(&public_key);
        v.write_u32::<BigEndian>(index)?;
        key.update(&v);
        let hmac = key.finalize().into_bytes();

        if hmac.len() != 64 {
            return Err(ChainGangError::IllegalState(
                "HMAC invalid length".to_string(),
            ));
        }

        let parent_pk = PublicKey::<Secp256k1>::from_sec1_bytes(&public_key)
            .map_err(|_| ChainGangError::BadData("Invalid parent public key".to_string()))?;
        let child_pk = child_public_key(&hmac[..32], &parent_pk)?;
        let child_bytes = child_pk.to_sec1_bytes();
        let pk_vec = child_bytes.to_vec();
        assert!(pk_vec.len() == 33);
        let child_public_key: [u8; 33] = pk_vec[..].try_into().unwrap();

        let child_chain_code = &hmac[32..];
        let fingerprint = self.fingerprint()?;

        ExtendedKey::new_public_key(
            network,
            self.depth() + 1,
            &fingerprint,
            index,
            child_chain_code,
            &child_public_key,
        )
    }

    /// Encodes an extended key into a string. For a private key the string
    /// is the xprv, so it is wiped when dropped, whichever kind it is.
    pub fn encode(&self) -> Zeroizing<String> {
        let checksum = sha256d(&self.0);
        let mut v = Zeroizing::new(Vec::with_capacity(82));
        v.extend_from_slice(&self.0);
        v.extend_from_slice(&checksum.0[..4]);
        Zeroizing::new(bs58::encode(&*v).into_string())
    }

    /// Checks the fields BIP-32 requires of a serialised extended key.
    ///
    /// The version must be one of the four known prefixes. A private key must
    /// have a `0x00` prefix and lie in `[1, n-1]`; a public key must be a
    /// compressed point on the curve. A depth 0 (master) key must have a zero
    /// parent fingerprint and a zero index.
    pub fn validate(&self) -> Result<(), ChainGangError> {
        let key_type = self.key_type()?;
        if self.depth() == 0 && self.parent_fingerprint() != [0; 4] {
            return Err(ChainGangError::BadData(
                "A depth 0 extended key must have a zero parent fingerprint".to_string(),
            ));
        }
        if self.depth() == 0 && self.index() != 0 {
            return Err(ChainGangError::BadData(
                "A depth 0 extended key must have a zero index".to_string(),
            ));
        }
        match key_type {
            ExtendedKeyType::Private => {
                if self.0[45] != 0 {
                    return Err(ChainGangError::BadData(
                        "Extended private key must have a 0x00 key prefix".to_string(),
                    ));
                }
                if !is_private_key_valid(&self.0[46..]) {
                    return Err(ChainGangError::BadData(
                        "Extended private key is not in the range 1 to n-1".to_string(),
                    ));
                }
            }
            ExtendedKeyType::Public => {
                if self.0[45] != 0x02 && self.0[45] != 0x03 {
                    return Err(ChainGangError::BadData(
                        "Extended public key must have a 0x02 or 0x03 key prefix".to_string(),
                    ));
                }
                PublicKey::<Secp256k1>::from_sec1_bytes(&self.0[45..]).map_err(|_| {
                    ChainGangError::BadData(
                        "Extended public key is not a point on the curve".to_string(),
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Decodes an extended key from a string and checks it with [`ExtendedKey::validate`]
    pub fn decode(s: &str) -> Result<ExtendedKey, ChainGangError> {
        let v = Zeroizing::new(bs58::decode(s).into_vec().map_err(base58_decode_error)?);
        // A serialised extended key is exactly the key plus its checksum. Check
        // the length before splitting rather than slicing past the end.
        if v.len() != EXTENDED_KEY_LEN + CHECKSUM_LEN {
            return Err(ChainGangError::BadArgument(format!(
                "Extended key must decode to {} bytes, got {}",
                EXTENDED_KEY_LEN + CHECKSUM_LEN,
                v.len()
            )));
        }
        let (key, decoded_checksum) = v.split_at(EXTENDED_KEY_LEN);
        let checksum = sha256d(key);
        if checksum.0[..CHECKSUM_LEN] != *decoded_checksum {
            return Err(ChainGangError::BadArgument("Invalid checksum".to_string()));
        }
        let mut extended_key = ExtendedKey([0; EXTENDED_KEY_LEN]);
        extended_key.0.clone_from_slice(key);
        extended_key.validate()?;
        Ok(extended_key)
    }
}

fn invalid_child_key() -> ChainGangError {
    ChainGangError::IllegalState(INVALID_CHILD_KEY_MSG.to_string())
}

/// Calls `derive` with `index`, then with each following index while it
/// reports an invalid child, as BIP-32 says ("proceed with the next value for
/// i"). Any other error is returned at once. `kind` names the key in the error
/// when no index up to `u32::MAX` gives a valid child.
fn first_valid_child(
    index: u32,
    kind: &str,
    mut derive: impl FnMut(u32) -> Result<ExtendedKey, ChainGangError>,
) -> Result<ExtendedKey, ChainGangError> {
    let mut idx = index;
    loop {
        match derive(idx) {
            Ok(key) => return Ok(key),
            Err(ChainGangError::IllegalState(ref msg)) if msg == INVALID_CHILD_KEY_MSG => {
                if idx == u32::MAX {
                    return Err(ChainGangError::BadData(format!(
                        "No valid BIP-32 child {kind} key found"
                    )));
                }
                idx += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Parses `IL`, the left half of a BIP-32 child HMAC, as a scalar tweak.
///
/// Any value below the curve order is a valid tweak, zero included; a value of
/// `n` or more makes the child invalid.
fn parse_child_tweak(il: &[u8]) -> Result<Scalar, ChainGangError> {
    if il.len() != 32 {
        return Err(ChainGangError::BadArgument(
            "Child tweak must be 32 bytes".to_string(),
        ));
    }
    let mut repr = Zeroizing::new(FieldBytes::default());
    repr.copy_from_slice(il);
    Option::<Scalar>::from(Scalar::from_repr(*repr)).ok_or_else(invalid_child_key)
}

/// BIP-32 private child key: `IL + k_par (mod n)`, invalid when it is zero.
fn child_secret_key(il: &[u8], parent: &SecretKey) -> Result<SecretKey, ChainGangError> {
    let mut tweak = parse_child_tweak(il)?;
    let mut parent_scalar = parent.to_nonzero_scalar();
    let mut child = tweak + *parent_scalar;
    let child_key = Option::<NonZeroScalar>::from(NonZeroScalar::new(child)).map(SecretKey::from);
    tweak.zeroize();
    parent_scalar.zeroize();
    child.zeroize();
    child_key.ok_or_else(invalid_child_key)
}

/// BIP-32 public child key: `IL*G + K_par`, invalid at the point at infinity.
fn child_public_key(
    il: &[u8],
    parent: &PublicKey<Secp256k1>,
) -> Result<PublicKey<Secp256k1>, ChainGangError> {
    let point = ProjectivePoint::GENERATOR * parse_child_tweak(il)? + parent.to_projective();
    PublicKey::<Secp256k1>::try_from(point).map_err(|_| invalid_child_key())
}

impl Zeroize for ExtendedKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ExtendedKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ExtendedKey {}

/// Reads the 78 raw bytes as they are; call [`ExtendedKey::validate`] to check them.
impl Serializable<ExtendedKey> for ExtendedKey {
    fn read(reader: &mut dyn Read) -> Result<ExtendedKey, ChainGangError> {
        let mut k = ExtendedKey([0; 78]);
        reader.read_exact(&mut k.0)?;
        Ok(k)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        writer.write_all(&self.0)?;
        Ok(())
    }
}

/// A public key prints as its encoding. A private one never does: `{:?}` is
/// how values reach logs and panic messages, and the xprv is the wallet. It
/// prints what identifies the key without revealing it (#286).
impl fmt::Debug for ExtendedKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.key_type() {
            // A public version is not enough: `new_public_key` and the public
            // `.0` field can put `0x00 || private key` behind it. Only a key
            // field that starts like a compressed public key is printed.
            Ok(ExtendedKeyType::Public) if matches!(self.0[45], 0x02 | 0x03) => {
                write!(f, "{}", self.encode().as_str())
            }
            // Private, a malformed public key, or a version this crate does
            // not know: the key bytes may be secret, so leave them out.
            key_type => f
                .debug_struct("ExtendedKey")
                .field("version", &format_args!("{:#010x}", self.version()))
                .field("key_type", &key_type.ok())
                .field("depth", &self.depth())
                .field("index", &self.index())
                .field("key", &format_args!("<redacted>"))
                .finish(),
        }
    }
}

impl PartialEq for ExtendedKey {
    fn eq(&self, other: &ExtendedKey) -> bool {
        // Compare in place: copies of the bytes would not be wiped
        self.0 == other.0
    }
}

impl Eq for ExtendedKey {}

/// Derives a key using the BIP-32 and BIP-44 shortened key notation.
///
/// A path starting with `m` derives private keys and needs an extended private
/// key. A path starting with `M` derives public keys from either kind: on an
/// extended private key, `M` alone returns its extended public key.
///
/// `master` is checked with [`ExtendedKey::validate`] first.
pub fn derive_extended_key(
    master: &ExtendedKey,
    path: &str,
) -> Result<ExtendedKey, ChainGangError> {
    master.validate()?;
    let parts: Vec<&str> = path.split('/').collect();
    // "m" keeps the private key; "M" is its public key, N(m) in BIP-32
    let (key_type, mut key) = match parts[0] {
        "m" => {
            if master.key_type()? == ExtendedKeyType::Public {
                let msg = "Cannot derive private key from public master";
                return Err(ChainGangError::BadArgument(msg.to_string()));
            }
            (ExtendedKeyType::Private, master.clone())
        }
        "M" => (ExtendedKeyType::Public, master.extended_public_key()?),
        _ => {
            let msg = "Path must start with m or M";
            return Err(ChainGangError::BadArgument(msg.to_string()));
        }
    };

    for part in parts[1..].iter() {
        if part.is_empty() {
            let msg = "Empty part";
            return Err(ChainGangError::BadArgument(msg.to_string()));
        }

        let index = if part.ends_with('\'') || part.ends_with('h') || part.ends_with('H') {
            let index: u32 = part
                .trim_end_matches('\'')
                .trim_end_matches('h')
                .trim_end_matches('H')
                .parse()?;
            if index >= HARDENED_KEY {
                let msg = "Key index is already hardened";
                return Err(ChainGangError::BadArgument(msg.to_string()));
            }
            index + HARDENED_KEY
        } else {
            part.parse()?
        };

        key = match key_type {
            ExtendedKeyType::Public => key.derive_public_key(index)?,
            ExtendedKeyType::Private => key.derive_private_key(index)?,
        };
    }

    Ok(key)
}

/// BIP-32 HMAC-SHA512 key for master extended key generation.
pub const BIP32_MASTER_SEED_KEY: &[u8] = b"Bitcoin seed";

/// Minimum BIP-32 seed length in bytes (128 bits).
pub const MIN_BIP32_SEED_LENGTH: usize = 16;

/// Derives a BIP-32 master extended private key from a seed (HMAC-SHA512).
pub fn master_extended_key_from_seed(
    network: Network,
    seed: &[u8],
) -> Result<ExtendedKey, ChainGangError> {
    if seed.len() < MIN_BIP32_SEED_LENGTH {
        return Err(ChainGangError::BadArgument(
            "BIP-32 seed must be at least 16 bytes".to_string(),
        ));
    }
    let mut mac = HmacSha512::new_from_slice(BIP32_MASTER_SEED_KEY)
        .map_err(|_| ChainGangError::IllegalState("HMAC-SHA512 init failed".to_string()))?;
    mac.update(seed);
    // The left half is the master private key
    let hmac: Zeroizing<[u8; 64]> = Zeroizing::new(mac.finalize().into_bytes().into());
    if !is_private_key_valid(&hmac[..32]) {
        return Err(ChainGangError::BadData(
            "BIP-32 master key invalid for seed".to_string(),
        ));
    }
    ExtendedKey::new_private_key(network, 0, &[0; 4], 0, &hmac[32..], &hmac[..32])
}

/// Checks that a private key is in valid SECP256K1 range
pub fn is_private_key_valid(key: &[u8]) -> bool {
    // Slices compare lexicographically, which for equal-length big-endian
    // numbers is numeric order
    key.len() == 32 && key < &SECP256K1_CURVE_ORDER[..] && key.iter().any(|b| *b != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex;

    #[test]
    fn decode_rejects_wrong_length() {
        // Valid base58 that decodes to too few bytes used to slice past the end
        // of the buffer. "1" is a single zero byte.
        for input in ["", "1", "111"] {
            assert!(
                ExtendedKey::decode(input).is_err(),
                "expected an error for {input:?}"
            );
        }
        // One byte too many is rejected on length rather than on checksum
        let long = bs58::encode(vec![0u8; EXTENDED_KEY_LEN + CHECKSUM_LEN + 1]).into_string();
        assert!(ExtendedKey::decode(&long).is_err());
    }

    #[test]
    fn decode_round_trips_an_encoded_key() {
        let key = master_private_key(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        );
        let encoded = key.encode();
        assert_eq!(ExtendedKey::decode(&encoded).unwrap().0, key.0);
    }

    #[test]
    fn private_key_range() {
        // Valid
        let mut max = SECP256K1_CURVE_ORDER;
        max[31] -= 1;
        assert!(is_private_key_valid(&max));
        assert!(is_private_key_valid(&[0x01; 32]));

        // Invalid
        assert!(!is_private_key_valid(&[0x00; 32]));
        assert!(!is_private_key_valid(&[0xff; 32]));
        assert!(!is_private_key_valid(&SECP256K1_CURVE_ORDER));
    }

    #[test]
    fn path() {
        // BIP-32 test vector 1
        let m = master_private_key("000102030405060708090a0b0c0d0e0f");
        assert!(derive_extended_key(&m, "m").unwrap().encode().as_str() == "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi");
        assert!(derive_extended_key(&m, "m").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8");
        assert!(derive_extended_key(&m, "m/0H").unwrap().encode().as_str() == "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7");
        assert!(derive_extended_key(&m, "m/0H").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw");
        assert!(derive_extended_key(&m, "m/0h/1").unwrap().encode().as_str() == "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs");
        assert!(
            derive_extended_key(&m, "m/0h/1")
                .unwrap()
                .extended_public_key()
                .unwrap()
                .encode().as_str()
                == "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
        );
        assert!(derive_extended_key(&m, "m/0h/1/2'").unwrap().encode().as_str() == "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM");
        assert!(
            derive_extended_key(&m, "m/0h/1/2'")
                .unwrap()
                .extended_public_key()
                .unwrap()
                .encode().as_str()
                == "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5"
        );
        assert!(derive_extended_key(&m, "m/0H/1/2H/2").unwrap().encode().as_str() == "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334");
        assert!(
            derive_extended_key(&m, "m/0H/1/2H/2")
                .unwrap()
                .extended_public_key()
                .unwrap()
                .encode().as_str()
                == "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"
        );
        assert!(
            derive_extended_key(&m, "m/0H/1/2H/2/1000000000")
                .unwrap()
                .encode().as_str()
                == "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76"
        );
        assert!(
            derive_extended_key(&m, "m/0H/1/2H/2/1000000000")
                .unwrap()
                .extended_public_key()
                .unwrap()
                .encode().as_str()
                == "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
        );

        // BIP-32 test vector 2
        let m = master_private_key("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542");
        assert!(derive_extended_key(&m, "m").unwrap().encode().as_str() == "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U");
        assert!(derive_extended_key(&m, "m").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB");
        assert!(derive_extended_key(&m, "m/0").unwrap().encode().as_str() == "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt");
        assert!(derive_extended_key(&m, "m/0").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH");
        assert!(derive_extended_key(&m, "m/0/2147483647H").unwrap().encode().as_str() == "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9");
        assert!(derive_extended_key(&m, "m/0/2147483647H").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a");
        assert!(derive_extended_key(&m, "m/0/2147483647H/1").unwrap().encode().as_str() == "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef");
        assert!(derive_extended_key(&m, "m/0/2147483647H/1").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon");
        assert!(derive_extended_key(&m, "m/0/2147483647H/1/2147483646H").unwrap().encode().as_str() == "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc");
        assert!(derive_extended_key(&m, "m/0/2147483647H/1/2147483646H").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL");
        assert!(derive_extended_key(&m, "m/0/2147483647H/1/2147483646H/2").unwrap().encode().as_str() == "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j");
        assert!(derive_extended_key(&m, "m/0/2147483647H/1/2147483646H/2").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt");

        // BIP-32 test vector 3
        let m = master_private_key("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be");
        assert!(derive_extended_key(&m, "m").unwrap().encode().as_str() == "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6");
        assert!(derive_extended_key(&m, "m").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13");
        assert!(derive_extended_key(&m, "m/0H").unwrap().encode().as_str() == "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L");
        assert!(derive_extended_key(&m, "m/0H").unwrap().extended_public_key().unwrap().encode().as_str() == "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y");
    }

    #[test]
    fn new_public_key() {
        let key = ExtendedKey::new_public_key(
            Network::BSV_Testnet,
            111,
            &[0, 1, 2, 3],
            44,
            &[5; 32],
            &[6; 33],
        )
        .unwrap();
        assert!(key.network().unwrap() == Network::BSV_Testnet);
        assert!(key.key_type().unwrap() == ExtendedKeyType::Public);
        assert!(key.depth() == 111);
        assert!(key.parent_fingerprint() == [0_u8, 1_u8, 2_u8, 3_u8]);
        assert!(key.index() == 44);
        assert!(*key.chain_code() == [5_u8; 32]);
        assert!(
            key.public_key().unwrap()[1..] == [6_u8; 32] && key.public_key().unwrap()[0] == 6_u8
        );

        // Errors
        assert!(ExtendedKey::new_public_key(
            Network::BSV_Testnet,
            111,
            &[0, 1, 2],
            44,
            &[5; 32],
            &[6; 33],
        )
        .is_err());
        assert!(ExtendedKey::new_public_key(
            Network::BSV_Testnet,
            111,
            &[0, 1, 2, 3],
            44,
            &[5; 31],
            &[6; 33],
        )
        .is_err());
        assert!(ExtendedKey::new_public_key(
            Network::BSV_Testnet,
            111,
            &[0, 1, 2, 3],
            44,
            &[5; 32],
            &[6; 32],
        )
        .is_err());
    }

    #[test]
    fn new_private_key() {
        let key = ExtendedKey::new_private_key(
            Network::BSV_Mainnet,
            255,
            &[4, 5, 6, 7],
            HARDENED_KEY + 100,
            &[7; 32],
            &[8; 32],
        )
        .unwrap();
        assert!(key.network().unwrap() == Network::BSV_Mainnet);
        assert!(key.key_type().unwrap() == ExtendedKeyType::Private);
        assert!(key.depth() == 255);
        assert!(key.parent_fingerprint() == [4_u8, 5_u8, 6_u8, 7_u8]);
        assert!(key.index() == HARDENED_KEY + 100);
        assert!(*key.chain_code() == [7_u8; 32]);
        assert!(*key.private_key().unwrap() == [8_u8; 32]);

        // Errors
        assert!(ExtendedKey::new_private_key(
            Network::BSV_Mainnet,
            255,
            &[4, 5, 6],
            HARDENED_KEY + 100,
            &[7; 32],
            &[8; 32],
        )
        .is_err());
        assert!(ExtendedKey::new_private_key(
            Network::BSV_Mainnet,
            255,
            &[4, 5, 6, 7],
            HARDENED_KEY + 100,
            &[7],
            &[8; 32],
        )
        .is_err());
        assert!(ExtendedKey::new_private_key(
            Network::BSV_Mainnet,
            255,
            &[4, 5, 6, 7],
            HARDENED_KEY + 100,
            &[7; 32],
            &[8; 33],
        )
        .is_err());
    }

    #[test]
    fn invalid() {
        let k = ExtendedKey([5; 78]);
        assert!(k.network().is_err());
        assert!(k.key_type().is_err());
    }

    #[test]
    fn public_derivation_matches_private_extended_public_key() {
        let m = master_extended_key_from_seed(
            Network::BSV_Mainnet,
            &hex::decode("000102030405060708090a0b0c0d0e0f").unwrap(),
        )
        .unwrap();
        let hardened_child_pub = derive_extended_key(&m, "m/0H")
            .unwrap()
            .extended_public_key()
            .unwrap();
        let from_private = derive_extended_key(&m, "m/0h/1")
            .unwrap()
            .extended_public_key()
            .unwrap();
        let from_public = derive_extended_key(&hardened_child_pub, "M/1").unwrap();
        assert_eq!(from_private, from_public);
        assert_eq!(
            from_public.encode().as_str(),
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
        );

        let m2 = master_extended_key_from_seed(
            Network::BSV_Mainnet,
            &hex::decode(
                "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
            )
            .unwrap(),
        )
        .unwrap();
        let account_pub = derive_extended_key(&m2, "m/0")
            .unwrap()
            .extended_public_key()
            .unwrap();
        let from_private = derive_extended_key(&m2, "m/0/1")
            .unwrap()
            .extended_public_key()
            .unwrap();
        let from_public = derive_extended_key(&account_pub, "M/1").unwrap();
        assert_eq!(from_private, from_public);
    }

    #[test]
    fn master_from_seed_rejects_short_seed() {
        assert!(master_extended_key_from_seed(Network::BSV_Mainnet, &[0u8; 8]).is_err());
    }

    #[test]
    fn encode_decode() {
        let k = master_private_key("0123456789abcdef0123456789abcdef");
        assert!(k == ExtendedKey::decode(&k.encode()).unwrap());
        let k = derive_extended_key(&k, "M/1/2/3/4/5").unwrap();
        assert!(k == ExtendedKey::decode(&k.encode()).unwrap());
    }

    #[test]
    fn decode_rejects_bip32_test_vector_5() {
        // BIP-32 test vector 5: each of these must be rejected, and for the
        // reason in its comment, not by an earlier check such as the checksum.
        // (expected error fragment, encoded key)
        let invalid = [
            // pubkey version / prvkey mismatch
            ("0x02 or 0x03 key prefix", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm"),
            // prvkey version / pubkey mismatch
            ("0x00 key prefix", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH"),
            // invalid pubkey prefix 04
            ("0x02 or 0x03 key prefix", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn"),
            // invalid prvkey prefix 04
            ("0x00 key prefix", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ"),
            // invalid pubkey prefix 01
            ("0x02 or 0x03 key prefix", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4"),
            // invalid prvkey prefix 01
            ("0x00 key prefix", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J"),
            // zero depth with non-zero parent fingerprint
            ("zero parent fingerprint", "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv"),
            ("zero parent fingerprint", "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ"),
            // zero depth with non-zero index
            ("zero index", "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN"),
            ("zero index", "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8"),
            // unknown extended key version
            ("Unknown extended key version", "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4"),
            ("Unknown extended key version", "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9"),
            // private key 0 not in 1..n-1
            ("range 1 to n-1", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx"),
            // private key n not in 1..n-1
            ("range 1 to n-1", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G"),
            // invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007
            ("not a point on the curve", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY"),
            // invalid checksum
            ("Invalid checksum", "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL"),
        ];
        for (expected, s) in invalid {
            let err = ExtendedKey::decode(s).expect_err(s).to_string();
            assert!(
                err.contains(expected),
                "{s}: expected {expected:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn decode_rejects_each_invalid_field() {
        // Layout: version(4) depth(1) parent fingerprint(4) index(4) chain code(32) key(33)
        let xprv = master_extended_key_from_seed(Network::BSV_Mainnet, &[7u8; 32]).unwrap();
        let xpub = xprv.extended_public_key().unwrap();
        let child_prv = derive_extended_key(&xprv, "m/1").unwrap();
        let child_pub = child_prv.extended_public_key().unwrap();

        let rejects = |label: &str, k: [u8; EXTENDED_KEY_LEN]| {
            assert!(
                ExtendedKey::decode(&ExtendedKey(k).encode()).is_err(),
                "expected {label} to be rejected"
            );
            assert!(ExtendedKey(k).validate().is_err(), "validate: {label}");
        };
        let mut k = xprv.0;
        k[0..4].fill(0);
        rejects("unknown version", k);
        for prefix in [0x01, 0x02, 0x03, 0x04] {
            let mut k = xprv.0;
            k[45] = prefix;
            rejects("xprv key prefix not 0x00", k);
        }
        let mut k = xprv.0;
        k[46..78].fill(0);
        rejects("xprv key 0", k);
        let mut k = xprv.0;
        k[46..78].fill(0xff);
        rejects("xprv key 2^256 - 1", k);
        let mut k = xprv.0;
        k[46..78].copy_from_slice(&SECP256K1_CURVE_ORDER);
        rejects("xprv key n", k);
        for prefix in [0x00, 0x01, 0x04, 0x05] {
            let mut k = xpub.0;
            k[45] = prefix;
            rejects("xpub key prefix not 0x02/0x03", k);
        }
        let mut k = xpub.0;
        k[46..78].fill(0);
        rejects("xpub x = 0", k);
        for base in [xprv.0, xpub.0] {
            let mut k = base;
            k[5..9].copy_from_slice(&[1, 2, 3, 4]);
            rejects("depth 0 with a parent fingerprint", k);
            for i in 5..9 {
                let mut k = base;
                k[i] = 1;
                rejects("depth 0 with one fingerprint byte set", k);
            }
            for i in 9..13 {
                let mut k = base;
                k[i] = 1;
                rejects("depth 0 with an index", k);
            }
        }

        // Each valid key, master and child, mainnet and testnet, is accepted
        let tprv = master_extended_key_from_seed(Network::BSV_Testnet, &[7u8; 32]).unwrap();
        let tpub = tprv.extended_public_key().unwrap();
        for k in [xprv, xpub, child_prv.clone(), child_pub, tprv, tpub] {
            assert_eq!(ExtendedKey::decode(&k.encode()).unwrap(), k);
            k.validate().unwrap();
        }
        // A child key may have any fingerprint and index; only depth 0 is restricted
        assert_ne!(child_prv.parent_fingerprint(), [0; 4]);
        assert_eq!(child_prv.index(), 1);
    }

    #[test]
    fn private_key_range_is_lexicographic() {
        // Greater than n in the first differing byte, lower in a later one
        let mut above = [0u8; 32];
        above[..16].fill(0xff);
        assert!(!is_private_key_valid(&above));
        // n + 1 and n with the last byte raised
        let mut n_plus_1 = SECP256K1_CURVE_ORDER;
        n_plus_1[31] += 1;
        assert!(!is_private_key_valid(&n_plus_1));
        // Just below n in an early byte, larger later
        let mut below = SECP256K1_CURVE_ORDER;
        below[16] -= 1;
        below[17..].fill(0xff);
        assert!(is_private_key_valid(&below));
        // Smallest valid key
        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(is_private_key_valid(&one));
        // Wrong lengths
        assert!(!is_private_key_valid(&[1u8; 31]));
        assert!(!is_private_key_valid(&[1u8; 33]));
    }

    #[test]
    fn capital_m_returns_the_public_key() {
        let xprv = master_private_key("000102030405060708090a0b0c0d0e0f");
        let xpub = xprv.extended_public_key().unwrap();
        assert_eq!(derive_extended_key(&xprv, "M").unwrap(), xpub);
        assert_eq!(derive_extended_key(&xpub, "M").unwrap(), xpub);
        assert_eq!(derive_extended_key(&xprv, "m").unwrap(), xprv);
        assert_eq!(
            derive_extended_key(&xprv, "M/1").unwrap(),
            derive_extended_key(&xpub, "M/1").unwrap()
        );
        assert!(derive_extended_key(&xpub, "m").is_err());
    }

    #[test]
    fn child_key_zero_tweak_is_valid() {
        // BIP-32: IL = 0 is valid; only IL >= n or a zero child key is invalid
        let parent = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let child = child_secret_key(&[0u8; 32], &parent).unwrap();
        assert_eq!(child.to_bytes(), parent.to_bytes());
        let parent_pub = parent.public_key();
        assert_eq!(
            child_public_key(&[0u8; 32], &parent_pub).unwrap(),
            parent_pub
        );
    }

    #[test]
    fn invalid_child_skips_to_the_next_index() {
        // BIP-32 gives no input that makes a child invalid with a findable
        // index (probability about 2^-127), so drive the loop with a stand-in.
        let k = master_private_key("0123456789abcdef0123456789abcdef");
        let mut tried = vec![];
        let skip = [5, 6, 8];
        let child = first_valid_child(5, "private", |idx| {
            tried.push(idx);
            if skip.contains(&idx) {
                Err(invalid_child_key())
            } else {
                k.derive_private_key(idx)
            }
        })
        .unwrap();
        assert_eq!(tried, [5, 6, 7]);
        assert_eq!(child.index(), 7);
        assert_eq!(child, k.derive_private_key(7).unwrap());

        // A valid first index is used as it is.
        let child = first_valid_child(9, "private", |idx| k.derive_private_key(idx)).unwrap();
        assert_eq!(child.index(), 9);

        // Other errors are not retried.
        let mut tried = vec![];
        let err = first_valid_child(5, "private", |idx| {
            tried.push(idx);
            Err(ChainGangError::BadData("other".to_string()))
        })
        .unwrap_err();
        assert_eq!(tried, [5]);
        assert_eq!(
            err.to_string(),
            ChainGangError::BadData("other".to_string()).to_string()
        );

        // No index past u32::MAX: an invalid child there is an error, not a wrap to 0.
        let mut tried = vec![];
        let err = first_valid_child(u32::MAX - 1, "public", |idx| {
            tried.push(idx);
            Err(invalid_child_key())
        })
        .unwrap_err();
        assert_eq!(tried, [u32::MAX - 1, u32::MAX]);
        assert!(
            err.to_string()
                .contains("No valid BIP-32 child public key found"),
            "{err}"
        );
    }

    #[test]
    fn derive_validates_its_input() {
        let k = master_private_key("0123456789abcdef0123456789abcdef");
        let mut zero_key = k.0;
        zero_key[46..].fill(0);
        let bad = ExtendedKey(zero_key);
        for path in ["m", "M", "m/1", "M/1"] {
            let err = derive_extended_key(&bad, path).unwrap_err();
            assert!(err.to_string().contains("range 1 to n-1"), "{path}: {err}");
        }
        let err = bad.derive_private_key(1).unwrap_err();
        assert!(err.to_string().contains("range 1 to n-1"), "{err}");
        let mut off_curve = k.extended_public_key().unwrap().0;
        off_curve[46..].fill(0);
        let bad = ExtendedKey(off_curve);
        let err = bad.derive_public_key(1).unwrap_err();
        assert!(
            err.to_string().contains("not a point on the curve"),
            "{err}"
        );
    }

    #[test]
    fn child_key_invalid_tweaks() {
        let is_skip = |r: Result<(), ChainGangError>| matches!(r, Err(ChainGangError::IllegalState(ref m)) if m == INVALID_CHILD_KEY_MSG);
        let parent = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let parent_pub = parent.public_key();
        // IL = n - k makes the child key zero and the child point infinity
        let neg: [u8; 32] = (-*parent.to_nonzero_scalar()).to_bytes().into();
        assert!(is_skip(child_secret_key(&neg, &parent).map(|_| ())));
        assert!(is_skip(child_public_key(&neg, &parent_pub).map(|_| ())));
        // IL >= n
        for il in [SECP256K1_CURVE_ORDER, [0xff; 32]] {
            assert!(is_skip(child_secret_key(&il, &parent).map(|_| ())));
            assert!(is_skip(child_public_key(&il, &parent_pub).map(|_| ())));
        }
        // A wrong-length IL is never a valid tweak
        assert!(child_secret_key(&[0u8; 31], &parent).is_err());
        assert!(child_public_key(&[0u8; 31], &parent_pub).is_err());
        // The private and public paths agree on an ordinary tweak
        let il = [0x22; 32];
        assert_eq!(
            child_secret_key(&il, &parent).unwrap().public_key(),
            child_public_key(&il, &parent_pub).unwrap()
        );
    }

    #[test]
    fn extended_key_is_wiped_when_dropped() {
        let xprv = master_private_key("000102030405060708090a0b0c0d0e0f");
        assert_ne!(xprv.0, [0; EXTENDED_KEY_LEN]);
        // MaybeUninit never drops what it holds, so the key is dropped once,
        // below, and its storage stays in place to be read afterwards.
        let mut slot = std::mem::MaybeUninit::new(xprv);
        // SAFETY: the slot holds the valid key it was created with, and
        // nothing else drops it.
        unsafe { std::ptr::drop_in_place(slot.as_mut_ptr()) };
        // SAFETY: the pointer is to the key's byte array inside `slot`, which
        // is still in scope, so it is valid and aligned for a [u8; 78] read.
        // Those bytes are initialised (drop wrote zeros over them), and any
        // bytes are a valid [u8; 78]. No reference to the dropped key is made.
        let bytes = unsafe { std::ptr::read_volatile(&raw const (*slot.as_ptr()).0) };
        assert_eq!(bytes, [0; EXTENDED_KEY_LEN]);
    }

    #[test]
    fn hash_and_hmac_state_is_wiped_on_drop() {
        // Fails to compile if the sha2 "zeroize" feature is dropped. HmacSha512
        // holds two SHA-512 cores, which wipe themselves on drop, and a block
        // buffer, which digest's "zeroize" feature (enabled by sha2's) wipes.
        fn wiped_on_drop<T: ZeroizeOnDrop>() {}
        wiped_on_drop::<Sha512>();
        wiped_on_drop::<<Sha512 as sha2::digest::block_api::CoreProxy>::Core>();
        wiped_on_drop::<ExtendedKey>();
    }

    #[test]
    fn extended_key_zeroize() {
        let mut k = master_private_key("000102030405060708090a0b0c0d0e0f");
        k.zeroize();
        assert_eq!(k.0, [0; EXTENDED_KEY_LEN]);
    }

    fn master_private_key(seed: &str) -> ExtendedKey {
        master_extended_key_from_seed(Network::BSV_Mainnet, &hex::decode(seed).unwrap()).unwrap()
    }
}
