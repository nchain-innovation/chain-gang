use k256::ecdsa::{SigningKey, VerifyingKey};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    messages::Tx,
    network::Network,
    script::{
        op_codes::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160},
        Script,
    },
    transaction::{
        generate_signature,
        p2pkh::create_unlock_script,
        sighash::{sighash, sighash_checksig_index, uses_constant_digest, SigHashCache},
    },
    util::{hash160, ChainGangError, Hash256},
    wallet::base58_checksum::{
        decode_base58_checksum_zeroizing, encode_base58_checksum, encode_base58_checksum_zeroizing,
    },
};

/// WIF version byte prefix for mainnet private keys.
pub const MAIN_PRIVATE_KEY: u8 = 0x80;
/// WIF version byte prefix for testnet private keys.
pub const TEST_PRIVATE_KEY: u8 = 0xef;

const MAIN_PUBKEY_HASH: u8 = 0x00;
const TEST_PUBKEY_HASH: u8 = 0x6f;

/// The WIF version byte for `network`: 0x80 on mainnet, and 0xef on testnet,
/// STN and regtest, which share it as in the node's chainparams. BTC and BCH
/// networks are an error: chain-gang defines no keys for them.
pub fn wif_prefix(network: Network) -> Result<u8, ChainGangError> {
    match network {
        Network::BSV_Mainnet => Ok(MAIN_PRIVATE_KEY),
        Network::BSV_Testnet | Network::BSV_STN | Network::BSV_Regtest => Ok(TEST_PRIVATE_KEY),
        Network::BTC_Mainnet
        | Network::BTC_Testnet
        | Network::BCH_Mainnet
        | Network::BCH_Testnet => Err(ChainGangError::BadArgument(format!(
            "{network} has no WIF version byte in chain-gang"
        ))),
    }
}

/// Encodes a private key as WIF for `network`, with the `0x01` suffix that
/// marks a compressed public key only if `compressed`. The inverse of
/// [`decode_wif`]. The WIF is wiped when dropped.
pub fn encode_wif(
    private_key: &SigningKey,
    network: Network,
    compressed: bool,
) -> Result<Zeroizing<String>, ChainGangError> {
    // The key's bytes are wiped when dropped, as is every copy made on the
    // way to the string
    let key = Zeroizing::new(private_key.to_bytes());
    Ok(encode_wif_bytes(&key, wif_prefix(network)?, compressed))
}

/// Encodes 32 private-key bytes as WIF under `prefix`. The copies made on
/// the way are wiped when dropped.
pub(crate) fn encode_wif_bytes(key: &[u8], prefix: u8, compressed: bool) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(34));
    bytes.push(prefix);
    bytes.extend_from_slice(key);
    if compressed {
        bytes.push(0x01);
    }
    encode_base58_checksum_zeroizing(&bytes)
}

/// Decodes a WIF string into its network, signing key and whether the key's
/// public key is compressed.
///
/// The version byte 0xef is shared by testnet, STN and regtest, so a WIF for
/// any of them decodes as [`Network::BSV_Testnet`].
///
/// As in the node (`CBitcoinSecret::IsValid`), the payload after the version
/// byte must be 32 bytes (an uncompressed key) or 33 ending in `0x01` (a
/// compressed one). Anything else is rejected, rather than, as before,
/// shorter payloads being left-padded into a different key.
pub fn decode_wif(wif: &str) -> Result<(Network, SigningKey, bool), ChainGangError> {
    // The decoded bytes, and the key slice taken from them, are wiped when
    // dropped
    let decode = decode_base58_checksum_zeroizing(wif)?;
    let (&prefix, payload) = decode
        .split_first()
        .ok_or(ChainGangError::BadData("Invalid wif length".to_string()))?;
    let network: Network = match prefix {
        MAIN_PRIVATE_KEY => Network::BSV_Mainnet,
        TEST_PRIVATE_KEY => Network::BSV_Testnet,
        _ => {
            return Err(ChainGangError::BadArgument(format!(
                "{prefix:02x?} does not correspond to a mainnet nor testnet address."
            )));
        }
    };
    let (key_bytes, compressed) = match payload {
        [key @ .., 1] if key.len() == 32 => (key, true),
        key if key.len() == 32 => (key, false),
        _ => {
            return Err(ChainGangError::BadData(
                "Invalid wif: the key must be 32 bytes, or 33 ending in 0x01".to_string(),
            ))
        }
    };
    let private_key = SigningKey::from_slice(key_bytes)?;
    Ok((network, private_key, compressed))
}

/// Decodes a WIF string into its network and signing key.
///
/// Drops whether the key is compressed; use [`decode_wif`] or
/// [`Wallet::from_wif`] where the public key or address matters.
pub fn wif_to_network_and_private_key(wif: &str) -> Result<(Network, SigningKey), ChainGangError> {
    let (network, private_key, _) = decode_wif(wif)?;
    Ok((network, private_key))
}

/// Decodes a WIF string into its network and private key bytes, which are
/// wiped when dropped.
///
/// For callers that sign with [`crate::util::ecdsa`] and so hold no `k256`
/// key. The wrapper is [`crate::util::Zeroizing`], so they need no `zeroize`
/// dependency to store it either. Like [`wif_to_network_and_private_key`], it drops whether the key is
/// compressed; [`crate::util::ecdsa::public_key`] gives the compressed public
/// key.
///
/// ```rust
/// use chain_gang::util::{ecdsa, Zeroizing};
/// use chain_gang::wallet::wif_to_network_and_private_key_bytes;
///
/// struct Signer {
///     key: Zeroizing<[u8; 32]>,
/// }
///
/// let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
/// let (_network, key) = wif_to_network_and_private_key_bytes(wif).unwrap();
/// let signer = Signer { key };
/// let signature = ecdsa::sign_buffer(&signer.key, b"payload").unwrap();
/// let public_key = ecdsa::public_key(&signer.key).unwrap();
/// assert!(ecdsa::verify_buffer(&public_key, b"payload", &signature));
/// ```
pub fn wif_to_network_and_private_key_bytes(
    wif: &str,
) -> Result<(Network, Zeroizing<[u8; 32]>), ChainGangError> {
    let (network, private_key) = wif_to_network_and_private_key(wif)?;
    Ok((network, private_key_bytes(&private_key)))
}

/// `key`'s scalar as bytes, in a buffer wiped on drop. The `FieldBytes` that
/// `SigningKey::to_bytes` returns is wiped before it goes out of scope. This
/// wipes those two buffers only: copies the compiler makes on the stack when
/// the key or the returned array is moved, and the `k256`/`ecdsa` crates'
/// own temporaries, are not wiped (see `tests/key_material_wiped.rs`).
fn private_key_bytes(key: &SigningKey) -> Zeroizing<[u8; 32]> {
    let mut field_bytes = key.to_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&field_bytes);
    field_bytes.as_mut_slice().zeroize();
    out
}

/// Converts a compressed or uncompressed public key into a P2PKH address for `network`.
pub fn public_key_to_address(
    public_key: &[u8],
    network: Network,
) -> Result<String, ChainGangError> {
    let prefix_as_bytes: u8 = match network {
        Network::BSV_Mainnet => MAIN_PUBKEY_HASH,
        // STN and regtest use testnet's address version byte, as in the
        // node's chainparams and Network::addr_pubkeyhash_flag
        Network::BSV_Testnet | Network::BSV_STN | Network::BSV_Regtest => TEST_PUBKEY_HASH,
        Network::BTC_Mainnet
        | Network::BTC_Testnet
        | Network::BCH_Mainnet
        | Network::BCH_Testnet => {
            return Err(ChainGangError::BadArgument(format!(
                "{network} has no address version byte in chain-gang"
            )));
        }
    };
    // # 33 bytes compressed, 65 uncompressed.
    if public_key.len() != 33 && public_key.len() != 65 {
        return Err(ChainGangError::BadArgument(format!(
            "{} is an invalid length for a public key.",
            public_key.len()
        )));
    }
    let mut data: Vec<u8> = vec![prefix_as_bytes];
    data.extend(hash160(public_key).0);
    Ok(encode_base58_checksum(&data))
}

/// Builds a P2PKH locking script for the given public key hash (`hash160`).
pub fn p2pkh_script(h160: &[u8]) -> Script {
    let mut script = Script::new();
    script.append_slice(&[OP_DUP, OP_HASH160]);
    script.append_data(h160);
    script.append_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
    script
}

/// Computes the sighash for input `n_input` of `tx` given the previous output's script and amount.
pub fn create_sighash(
    tx: &Tx,
    n_input: usize,
    prev_lock_script: &Script,
    prev_amount: i64,
    sighash_flags: u8,
) -> Result<Hash256, ChainGangError> {
    let mut cache = SigHashCache::new();

    let sighash = sighash(
        tx,
        n_input,
        &prev_lock_script.0,
        prev_amount,
        sighash_flags,
        &mut cache,
    )?;
    Ok(sighash)
}

/// Computes the sighash for input `n_input` of `tx`, targeting a specific `OP_CHECKSIG` in the script.
pub fn create_sighash_checksig_index(
    tx: &Tx,
    n_input: usize,
    prev_lock_script: &Script,
    checksig_index: usize,
    prev_amount: i64,
    sighash_flags: u8,
) -> Result<Hash256, ChainGangError> {
    let mut cache = SigHashCache::new();

    let sighash = sighash_checksig_index(
        tx,
        n_input,
        &prev_lock_script.0,
        checksig_index,
        prev_amount,
        sighash_flags,
        &mut cache,
    )?;
    Ok(sighash)
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// A single-key wallet holding a private/public key pair and its network.
pub struct Wallet {
    /// The ECDSA signing (private) key.
    pub private_key: SigningKey,
    /// The ECDSA verifying (public) key.
    pub public_key: VerifyingKey,
    /// The network this key belongs to.
    pub network: Network,
    /// Whether the public key is serialised compressed (33 bytes) or
    /// uncompressed (65). It decides the address, the locking script and the
    /// key pushed when signing. A WIF records it; keys from anywhere else are
    /// compressed.
    pub compressed: bool,
}

impl Wallet {
    /// Creates a wallet from a WIF-encoded private key.
    ///
    /// Testnet, STN and regtest share one WIF version byte (0xef), so a WIF
    /// for any of them gives a [`Network::BSV_Testnet`] wallet. Set
    /// [`Wallet::network`] afterwards for STN or regtest.
    pub fn from_wif(wif_key: &str) -> Result<Self, ChainGangError> {
        let (network, private_key, compressed) = decode_wif(wif_key)?;
        let public_key = *private_key.verifying_key();

        Ok(Wallet {
            private_key,
            public_key,
            network,
            compressed,
        })
    }

    /// The WIF for this wallet's key, compressed or not as its public key is,
    /// so a wallet made from a WIF gives that WIF back. It is wiped when
    /// dropped.
    pub fn to_wif(&self) -> Result<Zeroizing<String>, ChainGangError> {
        encode_wif(&self.private_key, self.network, self.compressed)
    }

    /// Creates a wallet from an existing key pair and network, with a
    /// compressed public key. Set [`Wallet::compressed`] to `false` for an
    /// uncompressed one.
    pub fn new(private_key: SigningKey, public_key: VerifyingKey, network: Network) -> Self {
        Wallet {
            private_key,
            public_key,
            network,
            compressed: true,
        }
    }

    /// Builds a signing wallet from an extended **private** key (leaf or intermediate).
    pub fn from_extended_key(
        key: &crate::wallet::extended_key::ExtendedKey,
    ) -> Result<Self, ChainGangError> {
        if key.key_type()? != crate::wallet::extended_key::ExtendedKeyType::Private {
            return Err(ChainGangError::BadArgument(
                "Cannot build Wallet from an extended public key".to_string(),
            ));
        }
        let network = key.network()?;
        let private_key_bytes = key.private_key()?;
        let private_key = SigningKey::from_slice(&*private_key_bytes)?;
        let public_key = *private_key.verifying_key();
        // BIP-32 keys are always compressed
        Ok(Wallet {
            private_key,
            public_key,
            network,
            compressed: true,
        })
    }

    /// Returns the P2PKH address for this wallet's public key.
    pub fn get_address(&self) -> Result<String, ChainGangError> {
        public_key_to_address(&self.public_key_bytes(), self.network)
    }

    /// Returns the SEC1 encoding of the public key that this wallet's address,
    /// locking script and signatures use: 33 bytes if [`Wallet::compressed`],
    /// otherwise 65.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key
            .to_sec1_point(self.compressed)
            .as_bytes()
            .to_vec()
    }

    /// Returns the 33-byte compressed SEC1 encoding of the public key,
    /// whatever [`Wallet::compressed`] says. For the key this wallet's address
    /// uses, call [`Wallet::public_key_bytes`].
    pub fn public_key_serialize(&self) -> [u8; 33] {
        let vk_bytes = self.public_key.to_sec1_bytes();
        let vk_vec = vk_bytes.to_vec();
        vk_vec.try_into().unwrap()
    }

    /// Returns the P2PKH locking script for this wallet's public key.
    pub fn get_locking_script(&self) -> Script {
        p2pkh_script(&hash160(&self.public_key_bytes()).0)
    }

    /// Builds a P2PKH unlocking script from `signature` and this wallet's public key.
    pub fn create_unlock_script(&self, signature: &[u8]) -> Script {
        create_unlock_script(signature, &self.public_key_bytes())
    }

    /// Signs a precomputed sighash with this wallet's private key.
    ///
    /// Uses [`generate_signature`], including its refusal of the exact OTDA
    /// `uint256(1)` sentinel (raw bytes `01` followed by 31 zero bytes), for
    /// every `sighash_flags` value. That digest commits to no transaction fields.
    ///
    /// # Errors
    ///
    /// Returns [`ChainGangError::BadArgument`] for the reserved sentinel digest.
    pub fn sign_sighash(
        &self,
        sighash: Hash256,
        sighash_flags: u8,
    ) -> Result<Vec<u8>, ChainGangError> {
        // Get private key
        let private_key_as_bytes = private_key_bytes(&self.private_key);
        let signature = generate_signature(&private_key_as_bytes, &sighash, sighash_flags)?;
        Ok(signature)
    }

    /// Signs input `index` of `tx`, spending the matching output of `tx_in`, and sets its unlock script.
    pub fn sign_tx_input(
        &self,
        tx_in: &Tx,
        tx: &mut Tx,
        index: usize,
        sighash_flags: u8,
    ) -> Result<(), ChainGangError> {
        self.sign_tx_input_checksig_index(tx_in, tx, index, sighash_flags, 0)
    }

    /// Like `sign_tx_input`, but targets a specific `OP_CHECKSIG` via `checksig_index`.
    pub fn sign_tx_input_checksig_index(
        &self,
        tx_in: &Tx,
        tx: &mut Tx,
        index: usize,
        sighash_flags: u8,
        checksig_index: usize,
    ) -> Result<(), ChainGangError> {
        // Wallet policy: never sign a digest that commits to no transaction.
        if index >= tx.inputs.len() || uses_constant_digest(tx, index, u32::from(sighash_flags)) {
            return Err(ChainGangError::BadArgument(
                "refusing to sign an invalid input or OTDA constant digest".to_string(),
            ));
        }
        // Check correct input tx provided
        let prev_hash = tx.inputs[index].prev_output.hash;
        if prev_hash != tx_in.hash() {
            return Err(ChainGangError::BadArgument(format!(
                "Unable to find input tx {:?}",
                prev_hash
            )));
        }
        let prev_index = tx.inputs[index].prev_output.index;
        let prev_output = tx_in.outputs.get(prev_index as usize).ok_or_else(|| {
            ChainGangError::BadArgument(format!("Missing previous output {prev_index}"))
        })?;

        let sighash = create_sighash_checksig_index(
            tx,
            index,
            &prev_output.lock_script,
            checksig_index,
            prev_output.satoshis,
            sighash_flags,
        )?;
        // Sign sighash
        let signature = self.sign_sighash(sighash, sighash_flags)?;

        // Create unlocking script for input
        tx.inputs[index].unlock_script = self.create_unlock_script(&signature);
        Ok(())
    }

    /// Returns a clone of `tx` with input `index` signed using the given sighash flags.
    pub fn sign_tx_sighash_flags(
        &mut self,
        index: usize,
        input_tx: Tx,
        tx: Tx,
        sighash_flags: u8,
    ) -> Result<Tx, ChainGangError> {
        let mut new_tx = tx.clone();
        self.sign_tx_input(&input_tx, &mut new_tx, index, sighash_flags)?;
        Ok(new_tx)
    }

    /// Like `sign_tx_sighash_flags`, but targets a specific `OP_CHECKSIG` via `checksig_index`.
    pub fn sign_tx_sighash_flags_checksig_index(
        &mut self,
        index: usize,
        input_tx: Tx,
        tx: Tx,
        sighash_flags: u8,
        checksig_index: usize,
    ) -> Result<Tx, ChainGangError> {
        let mut new_tx = tx.clone();
        self.sign_tx_input_checksig_index(
            &input_tx,
            &mut new_tx,
            index,
            sighash_flags,
            checksig_index,
        )?;
        Ok(new_tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid compressed public key, so the function reaches the prefix choice
    const PUBKEY: [u8; 33] = [
        0x02, 0x50, 0x86, 0x3a, 0xd6, 0x4a, 0x87, 0xae, 0x8a, 0x2f, 0xe8, 0x3c, 0x1a, 0xf1, 0xa8,
        0x40, 0x3c, 0xb5, 0x3f, 0x53, 0xe4, 0x86, 0xd8, 0x51, 0x1d, 0xad, 0x8a, 0x04, 0x88, 0x7e,
        0x5b, 0x23, 0x52,
    ];

    #[test]
    fn regtest_addresses_match_testnet() {
        // Regtest shares testnet's version byte, which Network::addr_pubkeyhash_flag
        // already says. Before the match arms were made explicit, regtest fell into
        // the catch-all and this returned an error instead.
        let testnet = public_key_to_address(&PUBKEY, Network::BSV_Testnet).unwrap();
        let regtest = public_key_to_address(&PUBKEY, Network::BSV_Regtest).unwrap();
        assert_eq!(regtest, testnet);
        assert_ne!(
            regtest,
            public_key_to_address(&PUBKEY, Network::BSV_Mainnet).unwrap()
        );
    }

    /// STN uses testnet's address version byte too, as in the node's
    /// chainparams (111). It used to be rejected (#317).
    #[test]
    fn stn_addresses_match_testnet() {
        assert_eq!(
            public_key_to_address(&PUBKEY, Network::BSV_STN).unwrap(),
            public_key_to_address(&PUBKEY, Network::BSV_Testnet).unwrap()
        );
    }

    /// The WIF for private key 1, from the node's base58 vectors and the
    /// usual references: mainnet compressed and uncompressed.
    #[test]
    fn encode_wif_matches_known_wifs() {
        let mut one = [0u8; 32];
        one[31] = 1;
        let key = SigningKey::from_slice(&one).unwrap();
        assert_eq!(
            encode_wif(&key, Network::BSV_Mainnet, true)
                .unwrap()
                .as_str(),
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        );
        assert_eq!(
            encode_wif(&key, Network::BSV_Mainnet, false)
                .unwrap()
                .as_str(),
            "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"
        );
    }

    /// The byte form gives the same key and network as the `SigningKey`
    /// form, compressed or not, and its public key is the wallet's.
    #[test]
    fn wif_to_bytes_matches_signing_key() {
        let mut one = [0u8; 32];
        one[31] = 1;
        for wif in [
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf",
        ] {
            let (network, bytes) = wif_to_network_and_private_key_bytes(wif).unwrap();
            assert_eq!((network, *bytes), (Network::BSV_Mainnet, one));
        }
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let wif = encode_wif(&key, Network::BSV_Testnet, true).unwrap();
        let (network, bytes) = wif_to_network_and_private_key_bytes(&wif).unwrap();
        assert_eq!((network, *bytes), (Network::BSV_Testnet, [7; 32]));
        assert_eq!(
            crate::util::ecdsa::public_key(&bytes).unwrap(),
            Wallet::from_wif(&wif).unwrap().public_key_serialize()
        );
        assert!(wif_to_network_and_private_key_bytes("not a wif").is_err());
    }

    /// `encode_wif` and `decode_wif` round-trip the key and the compression
    /// flag. The test networks share one version byte (239), so all three
    /// decode as testnet.
    #[test]
    fn encode_wif_round_trips() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        for (net, decoded) in [
            (Network::BSV_Mainnet, Network::BSV_Mainnet),
            (Network::BSV_Testnet, Network::BSV_Testnet),
            (Network::BSV_STN, Network::BSV_Testnet),
            (Network::BSV_Regtest, Network::BSV_Testnet),
        ] {
            for compressed in [true, false] {
                let wif = encode_wif(&key, net, compressed).unwrap();
                let (network, private_key, flag) = decode_wif(&wif).unwrap();
                assert_eq!((network, flag), (decoded, compressed), "{net} {compressed}");
                assert_eq!(private_key, key);
                assert_eq!(
                    wif_prefix(net).unwrap(),
                    if net == Network::BSV_Mainnet {
                        MAIN_PRIVATE_KEY
                    } else {
                        TEST_PRIVATE_KEY
                    }
                );
            }
        }
        for net in [
            Network::BTC_Mainnet,
            Network::BTC_Testnet,
            Network::BCH_Mainnet,
            Network::BCH_Testnet,
        ] {
            assert!(encode_wif(&key, net, true).is_err(), "{net}");
        }
    }

    /// `Wallet::to_wif` gives back the WIF the wallet was made from,
    /// compressed or not.
    #[test]
    fn wallet_to_wif_round_trips() {
        for wif in [
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf",
        ] {
            assert_eq!(
                Wallet::from_wif(wif).unwrap().to_wif().unwrap().as_str(),
                wif
            );
        }
    }

    #[test]
    fn networks_without_an_address_prefix_are_rejected() {
        for net in [
            Network::BTC_Mainnet,
            Network::BTC_Testnet,
            Network::BCH_Mainnet,
            Network::BCH_Testnet,
        ] {
            assert!(
                public_key_to_address(&PUBKEY, net).is_err(),
                "{net} should be rejected"
            );
        }
    }
}
