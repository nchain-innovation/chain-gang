//! BIP-39 normalisation, length and whitespace (#283).
//!
//! - The mnemonic and passphrase must be NFKD-normalised before PBKDF2, and
//!   the wordlists are stored in NFKD, so composed (NFC) input, which most
//!   keyboards produce, must decode and give the same seed.
//! - A mnemonic must have 12, 15, 18, 21 or 24 words.
//! - The validated seed is computed from the words joined by single spaces,
//!   so the whitespace a user typed does not change the seed.
//!
//! The expected seeds below were computed independently with Python's
//! standard library: `hashlib.pbkdf2_hmac("sha512", NFKD(mnemonic),
//! "mnemonic" + NFKD(passphrase), 2048)`, as the BIP-39 reference does.

use chain_gang::util::ChainGangError;
use chain_gang::wallet::{
    load_wordlist, mnemonic_decode, mnemonic_encode, mnemonic_parse, mnemonic_to_seed,
    mnemonic_to_seed_validated, Wordlist, BIP39_ENTROPY_LENGTHS, BIP39_WORD_COUNTS,
};

const ABANDON_12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Spanish, typed composed (NFC): "oxígeno", "algodón" and "sureño" differ
/// from their NFKD form in the wordlist.
const SPANISH_NFC: &str =
    "estilo nutria multa lento oxígeno algodón lanza sureño oponer malla morir sagrado";
const SPANISH_ENTROPY: &str = "50f3be573eba7c125ebef3a410da4d68";
/// Passphrase "contraseña" with a composed ñ (U+00F1)
const SPANISH_PASSPHRASE: &str = "contrase\u{f1}a";
const SPANISH_SEED: &str = "24c852ad8b2053d1009c3193e9e30266a3424eb9e6b5009d91fff2d9bb60d0258e5f075b43ea22e9d1bd0ffee6778884eb84b062dcf364ebb5c88e77f716b707";

/// Japanese, composed, separated by the ideographic space U+3000 as BIP-39
/// specifies for Japanese. NFKD turns U+3000 into an ordinary space.
const JAPANESE_NFC: &str = "ねいき\u{3000}えほん\u{3000}えしゃく\u{3000}いわかん\u{3000}あしあと\u{3000}ごかん\u{3000}そうしん\u{3000}ややこしい\u{3000}うらがえす\u{3000}ふんそう\u{3000}てんない\u{3000}つづく";
const JAPANESE_ENTROPY: &str = "b6e38c6f08b0169cdf4f84183afa90cc";
/// From the Japanese BIP-39 test vectors' passphrase; NFKD changes ㍍ and
/// the half-width forms.
const JAPANESE_PASSPHRASE: &str = "㍍ガバヴァぱばぐゞちぢ十人十色";
const JAPANESE_SEED: &str = "2c9b7b25d6e1fc0f7a1eb2e44ab406031463180520237c909040a45bc096f62147cb35fcbb5b64a3bdc6b4469b2a0f516dae0299ff0d5aa10a7415695f0fef5c";

fn bad_argument<T: std::fmt::Debug>(r: Result<T, ChainGangError>) -> String {
    match r {
        Err(ChainGangError::BadArgument(msg)) => msg,
        other => panic!("expected BadArgument, got {other:?}"),
    }
}

#[test]
fn composed_and_decomposed_passphrases_give_the_same_seed() {
    let composed = mnemonic_to_seed(ABANDON_12, "\u{e9}");
    let decomposed = mnemonic_to_seed(ABANDON_12, "e\u{301}");
    assert_eq!(composed, decomposed);
}

#[test]
fn composed_spanish_mnemonic_decodes_and_gives_the_reference_seed() {
    let list = load_wordlist(Wordlist::Spanish);
    let words = mnemonic_parse(SPANISH_NFC);
    // Parsing returns the words in NFKD, as they are in the list
    assert!(words.iter().all(|w| list.contains(w)), "{words:?}");
    assert_eq!(
        hex::encode(mnemonic_decode(&words, &list).unwrap()),
        SPANISH_ENTROPY
    );
    // Decoding normalises words it is given directly, unparsed
    let unparsed: Vec<String> = SPANISH_NFC.split(' ').map(String::from).collect();
    assert_eq!(
        hex::encode(mnemonic_decode(&unparsed, &list).unwrap()),
        SPANISH_ENTROPY
    );
    let seed = mnemonic_to_seed_validated(SPANISH_NFC, SPANISH_PASSPHRASE, &list).unwrap();
    assert_eq!(hex::encode(seed), SPANISH_SEED);
    // The unvalidated function normalises too
    assert_eq!(
        hex::encode(mnemonic_to_seed(SPANISH_NFC, SPANISH_PASSPHRASE)),
        SPANISH_SEED
    );
}

#[test]
fn japanese_mnemonic_with_ideographic_spaces_gives_the_reference_seed() {
    let list = load_wordlist(Wordlist::Japanese);
    let words = mnemonic_parse(JAPANESE_NFC);
    assert_eq!(words.len(), 12);
    assert_eq!(
        hex::encode(mnemonic_decode(&words, &list).unwrap()),
        JAPANESE_ENTROPY
    );
    let seed = mnemonic_to_seed_validated(JAPANESE_NFC, JAPANESE_PASSPHRASE, &list).unwrap();
    assert_eq!(hex::encode(seed), JAPANESE_SEED);
    assert_eq!(
        hex::encode(mnemonic_to_seed(JAPANESE_NFC, JAPANESE_PASSPHRASE)),
        JAPANESE_SEED
    );
}

#[test]
fn only_bip39_word_counts_are_accepted() {
    let list = load_wordlist(Wordlist::English);
    for phrase in ["", "abandon", "abandon about"] {
        let msg = bad_argument(mnemonic_to_seed_validated(phrase, "", &list));
        assert!(msg.contains("12, 15, 18, 21 or 24"), "{phrase:?}: {msg}");
    }
    // Lengths whose checksum happens to be valid are still rejected: for
    // each count from 1 to 30 that is not a BIP-39 length, an all-"abandon"
    // phrase with some last word that satisfies the checksum, if any.
    for count in (1..=30).filter(|n| ![12, 15, 18, 21, 24].contains(n)) {
        let mut words = vec!["abandon".to_string(); count];
        for last in list.iter() {
            words[count - 1] = last.clone();
            let msg = bad_argument(mnemonic_decode(&words, &list));
            assert!(msg.contains("12, 15, 18, 21 or 24"), "{count} words: {msg}");
        }
    }
    // Every BIP-39 length round-trips
    for bytes in [16usize, 20, 24, 28, 32] {
        let entropy = vec![0x5au8; bytes];
        let words = mnemonic_encode(&entropy, &list).unwrap();
        assert_eq!(words.len(), bytes * 3 / 4);
        assert_eq!(*mnemonic_decode(&words, &list).unwrap(), entropy);
    }
}

#[test]
fn whitespace_does_not_change_the_validated_seed() {
    let list = load_wordlist(Wordlist::English);
    let single = mnemonic_to_seed_validated(ABANDON_12, "", &list).unwrap();
    // The BIP-39 reference seed for this mnemonic and an empty passphrase
    assert_eq!(hex::encode(*single), "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4");
    for variant in [
        ABANDON_12.replace("abandon about", "abandon  about"),
        format!("  {ABANDON_12}\n"),
        ABANDON_12.replace(' ', "\t"),
        ABANDON_12.replace(' ', "\u{3000}"),
    ] {
        let seed = mnemonic_to_seed_validated(&variant, "", &list).unwrap();
        assert_eq!(seed, single, "{variant:?}");
    }
}

#[test]
fn encode_rejects_entropy_that_would_not_decode_back() {
    let list = load_wordlist(Wordlist::English);
    // 15 bytes used to give 12 words that decode as 16 bytes plus a 4-bit
    // checksum; when the checksum happened to match, decoding returned data
    // that was not what had been encoded.
    for bytes in [0usize, 1, 4, 8, 12, 15, 17, 31, 33, 64] {
        let msg = bad_argument(mnemonic_encode(&vec![7u8; bytes], &list));
        assert!(msg.contains("16, 20, 24, 28 or 32"), "{bytes} bytes: {msg}");
    }
    // Every allowed length gives the matching word count and decodes back
    for (bytes, count) in BIP39_ENTROPY_LENGTHS.into_iter().zip(BIP39_WORD_COUNTS) {
        let entropy = vec![7u8; bytes];
        let words = mnemonic_encode(&entropy, &list).unwrap();
        assert_eq!(words.len(), count);
        assert_eq!(*mnemonic_decode(&words, &list).unwrap(), entropy);
    }
}

#[test]
fn encode_rejects_a_word_list_that_is_not_2048_words() {
    let list = load_wordlist(Wordlist::English);
    let msg = bad_argument(mnemonic_encode(&[0u8; 16], &list[..1024]));
    assert!(msg.contains("2048"), "{msg}");
}

#[test]
fn decode_rejects_a_word_list_that_is_not_2048_words() {
    // Every word of ABANDON_12 is among the first four of the list, so without
    // the length check a shorter or longer list would decode it.
    let list = load_wordlist(Wordlist::English);
    let words = mnemonic_parse(ABANDON_12);
    assert_eq!(*mnemonic_decode(&words, &list).unwrap(), vec![0u8; 16]);

    let msg = bad_argument(mnemonic_decode(&words, &list[..1024]));
    assert!(msg.contains("2048"), "{msg}");

    let mut longer = list.clone();
    longer.push("extra".to_string());
    let msg = bad_argument(mnemonic_decode(&words, &longer));
    assert!(msg.contains("2048"), "{msg}");
}
