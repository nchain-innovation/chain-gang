//! Functions to convert data to and from mnemonic words

use crate::util::{Bits, ChainGangError};
use hmac::Hmac;
use icu_normalizer::DecomposingNormalizerBorrowed;
use pbkdf2::pbkdf2;
use sha2::{Digest, Sha256, Sha512};
use std::borrow::Cow;
use std::str;
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

/// PBKDF2 iteration count for BIP-39 seed generation.
pub const BIP39_PBKDF2_ITERATIONS: u32 = 2048;

/// PBKDF2 salt prefix for BIP-39 (`mnemonic` + passphrase).
pub const BIP39_SALT_PREFIX: &str = "mnemonic";

/// The word counts BIP-39 allows: 128 to 256 bits of entropy in steps of 32,
/// plus one checksum bit per 32, in 11-bit words.
pub const BIP39_WORD_COUNTS: [usize; 5] = [12, 15, 18, 21, 24];

/// The entropy lengths, in bytes, BIP-39 allows: 128 to 256 bits in steps of
/// 32. They encode to [`BIP39_WORD_COUNTS`] words.
pub const BIP39_ENTROPY_LENGTHS: [usize; 5] = [16, 20, 24, 28, 32];

/// NFKD-normalises `text`, as BIP-39 requires of the mnemonic and the
/// passphrase. The published wordlists are stored in NFKD, so this also lets
/// composed input (as most keyboards type it) match them.
fn nfkd(text: &str) -> Cow<'_, str> {
    DecomposingNormalizerBorrowed::new_nfkd().normalize(text)
}

/// Splits a mnemonic phrase into NFKD-normalised words, on any whitespace
/// (including the ideographic space used between Japanese words). The words
/// are wiped when dropped, as is the normalised copy they are split from.
pub fn mnemonic_parse(mnemonic: &str) -> Zeroizing<Vec<String>> {
    let normalised = Zeroizing::new(nfkd(mnemonic).into_owned());
    Zeroizing::new(
        normalised
            .split_whitespace()
            .map(|word| word.to_string())
            .collect(),
    )
}

/// Derives a BIP-39 seed (64 bytes) from a mnemonic sentence and optional
/// passphrase.
///
/// Both are NFKD-normalised first, as BIP-39 specifies. The sentence is
/// otherwise hashed as given, without validation; use
/// [`mnemonic_to_seed_validated`] to check the words and ignore differences
/// in whitespace. The seed is wiped when dropped.
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Zeroizing<[u8; 64]> {
    // NFKD copies of secret text, and the salt holding the passphrase, are
    // wiped when dropped
    let mnemonic = Zeroizing::new(nfkd(mnemonic).into_owned());
    let passphrase = Zeroizing::new(nfkd(passphrase).into_owned());
    let salt = Zeroizing::new(format!("{}{}", BIP39_SALT_PREFIX, *passphrase));
    let mut seed = Zeroizing::new([0u8; 64]);
    pbkdf2::<HmacSha512>(
        mnemonic.as_bytes(),
        salt.as_bytes(),
        BIP39_PBKDF2_ITERATIONS,
        &mut *seed,
    )
    .expect("HMAC can take key of any size");
    seed
}

/// Validates a mnemonic against a word list and returns the BIP-39 seed.
///
/// The seed is derived from the validated words joined by single spaces, so
/// leading, trailing or repeated whitespace (or tabs, newlines or ideographic
/// spaces between words) does not change it.
pub fn mnemonic_to_seed_validated(
    mnemonic: &str,
    passphrase: &str,
    word_list: &[String],
) -> Result<Zeroizing<[u8; 64]>, ChainGangError> {
    // The words, the entropy they decode to and the sentence rebuilt from
    // them are wiped when dropped
    let words = mnemonic_parse(mnemonic);
    mnemonic_decode_zeroizing(&words, word_list)?;
    Ok(mnemonic_to_seed(
        &Zeroizing::new(words.join(" ")),
        passphrase,
    ))
}

/// Wordlist language
pub enum Wordlist {
    /// Simplified Chinese word list.
    ChineseSimplified,
    /// Traditional Chinese word list.
    ChineseTraditional,
    /// English word list.
    English,
    /// French word list.
    French,
    /// Italian word list.
    Italian,
    /// Japanese word list.
    Japanese,
    /// Korean word list.
    Korean,
    /// Spanish word list.
    Spanish,
}

/// Loads the word list for a given language
pub fn load_wordlist(wordlist: Wordlist) -> Vec<String> {
    match wordlist {
        Wordlist::ChineseSimplified => {
            load_wordlist_internal(include_bytes!("wordlists/chinese_simplified.txt"))
        }
        Wordlist::ChineseTraditional => {
            load_wordlist_internal(include_bytes!("wordlists/chinese_traditional.txt"))
        }
        Wordlist::English => load_wordlist_internal(include_bytes!("wordlists/english.txt")),
        Wordlist::French => load_wordlist_internal(include_bytes!("wordlists/french.txt")),
        Wordlist::Italian => load_wordlist_internal(include_bytes!("wordlists/italian.txt")),
        Wordlist::Japanese => load_wordlist_internal(include_bytes!("wordlists/japanese.txt")),
        Wordlist::Korean => load_wordlist_internal(include_bytes!("wordlists/korean.txt")),
        Wordlist::Spanish => load_wordlist_internal(include_bytes!("wordlists/spanish.txt")),
    }
}

fn load_wordlist_internal(bytes: &[u8]) -> Vec<String> {
    let text: String = str::from_utf8(bytes).unwrap().to_string();
    text.lines().map(|s| s.to_string()).collect()
}

/// Encodes entropy into a mnemonic using BIP-39.
///
/// `data` must be 16, 20, 24, 28 or 32 bytes (128 to 256 bits in steps of
/// 32), giving 12, 15, 18, 21 or 24 words, and `word_list` must have 2048
/// words. Other lengths are rejected rather than encoded: their words would
/// not decode back to the same data (#283). The words are wiped when dropped.
pub fn mnemonic_encode(
    data: &[u8],
    word_list: &[String],
) -> Result<Zeroizing<Vec<String>>, ChainGangError> {
    if !BIP39_ENTROPY_LENGTHS.contains(&data.len()) {
        return Err(ChainGangError::BadArgument(format!(
            "Entropy is {} bytes; BIP-39 allows 16, 20, 24, 28 or 32",
            data.len()
        )));
    }
    if word_list.len() != 2048 {
        return Err(ChainGangError::BadArgument(format!(
            "Word list has {} words; BIP-39 lists have 2048",
            word_list.len()
        )));
    }
    let hash = Sha256::digest(data);

    // One checksum bit per 32 bits of entropy; the total is then a whole
    // number of 11-bit words.
    let mut bits = Bits::from_slice(data, data.len() * 8);
    bits.append(&Bits::from_slice(hash.as_ref(), data.len() / 4));
    let words = Zeroizing::new(
        (0..bits.len / 11)
            .map(|i| word_list[bits.extract(i * 11, 11) as usize].clone())
            .collect(),
    );
    bits.data.zeroize();
    Ok(words)
}

/// Decodes a mnemonic into data using BIP-39.
///
/// The mnemonic must have 12, 15, 18, 21 or 24 words and `word_list` must
/// have 2048 words. Each word is NFKD-normalised before it is looked up, so
/// `word_list` must be in NFKD, as the lists from [`load_wordlist`] are.
/// The entropy is wiped when dropped.
pub fn mnemonic_decode(
    mnemonic: &[String],
    word_list: &[String],
) -> Result<Zeroizing<Vec<u8>>, ChainGangError> {
    mnemonic_decode_zeroizing(mnemonic, word_list)
}

/// [`mnemonic_decode`], with the entropy, and the bits it is built in, wiped
/// when they are dropped.
fn mnemonic_decode_zeroizing(
    mnemonic: &[String],
    word_list: &[String],
) -> Result<Zeroizing<Vec<u8>>, ChainGangError> {
    // Other lengths do not carry whole bytes of entropy, and for one or two
    // words the checksum is zero bits long, so anything would pass.
    if !BIP39_WORD_COUNTS.contains(&mnemonic.len()) {
        return Err(ChainGangError::BadArgument(format!(
            "Mnemonic has {} words; BIP-39 allows 12, 15, 18, 21 or 24",
            mnemonic.len()
        )));
    }
    // Each word carries 11 bits, so an index of 2048 or more would not fit.
    if word_list.len() != 2048 {
        return Err(ChainGangError::BadArgument(format!(
            "Word list has {} words; BIP-39 lists have 2048",
            word_list.len()
        )));
    }
    // Room for every bit up front: growing the vector would leave a copy of
    // the entropy in the freed block.
    let mut bits = Bits {
        data: Vec::with_capacity((mnemonic.len() * 11).div_ceil(8)),
        len: 0,
    };
    let result = mnemonic_decode_into(&mut bits, mnemonic, word_list);
    bits.data.zeroize();
    result
}

fn mnemonic_decode_into(
    bits: &mut Bits,
    mnemonic: &[String],
    word_list: &[String],
) -> Result<Zeroizing<Vec<u8>>, ChainGangError> {
    for (position, word) in mnemonic.iter().enumerate() {
        // A linear search, not `binary_search`: the BIP-39 lists are in their
        // published order, and the Chinese, Japanese, Spanish and French ones
        // are not in byte order (#275). 2048 short comparisons per word is
        // cheap next to the PBKDF2 that follows when deriving a seed.
        let normalised = nfkd(word);
        let value = match word_list.iter().position(|w| *w == normalised) {
            Some(value) => value,
            // Give the position, not the word: an unknown word is usually a
            // misspelt seed word, and error text ends up in logs (#286).
            None => {
                return Err(ChainGangError::BadArgument(format!(
                    "Word {} of the mnemonic is not in the word list",
                    position + 1
                )))
            }
        };
        // A word's 11 bits are part of the entropy too
        let mut word_bits = Bits::from_slice(&[(value >> 3) as u8, ((value & 7) as u8) << 5], 11);
        bits.append(&word_bits);
        word_bits.data.zeroize();
    }
    let data_len = bits.len * 32 / 33;
    let cs_len = bits.len / 33;
    let cs = Sha256::digest(&bits.data[0..data_len / 8]);

    let cs_bits = Bits::from_slice(cs.as_ref(), cs_len);
    if cs_bits.extract(0, cs_len) != bits.extract(data_len, cs_len) {
        return Err(ChainGangError::BadArgument("Invalid checksum".to_string()));
    }
    Ok(Zeroizing::new(bits.data[0..data_len / 8].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex;

    #[test]
    fn mnemonic_to_seed_vector() {
        let wordlist = load_wordlist(Wordlist::English);
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        mnemonic_decode(&mnemonic_parse(mnemonic), &wordlist).unwrap();
        let seed = mnemonic_to_seed(mnemonic, "");
        let expected = hex::decode(
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
        )
        .unwrap();
        assert_eq!(seed.as_slice(), expected.as_slice());
    }

    #[test]
    fn wordlists() {
        assert!(load_wordlist(Wordlist::ChineseSimplified).len() == 2048);
        assert!(load_wordlist(Wordlist::ChineseTraditional).len() == 2048);
        assert!(load_wordlist(Wordlist::English).len() == 2048);
        assert!(load_wordlist(Wordlist::French).len() == 2048);
        assert!(load_wordlist(Wordlist::Italian).len() == 2048);
        assert!(load_wordlist(Wordlist::Japanese).len() == 2048);
        assert!(load_wordlist(Wordlist::Korean).len() == 2048);
        assert!(load_wordlist(Wordlist::Spanish).len() == 2048);
    }

    #[test]
    fn encode_decode() {
        let mut data = Vec::new();
        for i in 0..16 {
            data.push(i);
        }
        let wordlist = load_wordlist(Wordlist::English);
        assert!(
            *mnemonic_decode(&mnemonic_encode(&data, &wordlist).unwrap(), &wordlist).unwrap()
                == data
        );
    }

    #[test]
    fn invalid() {
        let wordlist = load_wordlist(Wordlist::English);
        assert!(mnemonic_encode(&[], &wordlist).is_err());
        // An empty mnemonic is not a BIP-39 length (#283)
        assert!(mnemonic_decode(&[], &wordlist).is_err());

        let mut data = Vec::new();
        for i in 0..16 {
            data.push(i);
        }
        let mnemonic = mnemonic_encode(&data, &wordlist).unwrap();

        let mut bad_checksum = mnemonic.clone();
        bad_checksum[0] = "hello".to_string();
        assert!(mnemonic_decode(&bad_checksum, &wordlist).is_err());

        let mut bad_word = mnemonic.clone();
        bad_word[0] = "123".to_string();
        assert!(mnemonic_decode(&bad_word, &wordlist).is_err());
    }

    #[test]
    fn test_vectors() {
        let wordlist = load_wordlist(Wordlist::English);

        let h = hex::decode("00000000000000000000000000000000").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");

        let h = hex::decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "legal winner thank year wave sausage worth useful legal winner thank yellow");

        let h = hex::decode("80808080808080808080808080808080").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(
            n == "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"
        );

        let h = hex::decode("ffffffffffffffffffffffffffffffff").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");

        let h = hex::decode("000000000000000000000000000000000000000000000000").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent");

        let h = hex::decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will");

        let h = hex::decode("808080808080808080808080808080808080808080808080").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always");

        let h = hex::decode("ffffffffffffffffffffffffffffffffffffffffffffffff").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when");

        let h = hex::decode("0000000000000000000000000000000000000000000000000000000000000000")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art");

        let h = hex::decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title");

        let h = hex::decode("8080808080808080808080808080808080808080808080808080808080808080")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless");

        let h = hex::decode("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote");

        let h = hex::decode("9e885d952ad362caeb4efe34a8e91bd2").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(
            n == "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic"
        );

        let h = hex::decode("6610b25967cdcca9d59875f5cb50b0ea75433311869e930b").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog");

        let h = hex::decode("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length");

        let h = hex::decode("c0ba5a8e914111210f2bd131f3d5e08d").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "scheme spot photo card baby mountain device kick cradle pact join borrow");

        let h = hex::decode("6d9be1ee6ebd27a258115aad99b7317b9c8d28b6d76431c3").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave");

        let h = hex::decode("9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside");

        let h = hex::decode("23db8160a31d3e0dca3688ed941adbf3").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "cat swing flag economy stadium alone churn speed unique patch report train");

        let h = hex::decode("8197a4a47f0425faeaa69deebc05ca29c0a5b5cc76ceacc0").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack supply proud access");

        let h = hex::decode("066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform");

        let h = hex::decode("f30f8c1da665478f49b001d94c5fc452").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(
            n == "vessel ladder alter error federal sibling chat ability sun glass valve picture"
        );

        let h = hex::decode("c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05").unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump");

        let h = hex::decode("f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f")
            .unwrap();
        let n = mnemonic_encode(&h, &wordlist).unwrap().join(" ");
        assert!(n == "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold");
    }
}
