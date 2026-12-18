//! Every BIP-39 wordlist decodes, not only the ones in byte order (#275).
//!
//! `mnemonic_decode` looked words up with `binary_search`, but the Chinese,
//! Japanese, Spanish and French lists are not in byte order, so most of
//! their words were reported as not in the list.

use chain_gang::util::ChainGangError;
use chain_gang::wallet::{load_wordlist, mnemonic_decode, mnemonic_encode, Wordlist};

fn all_wordlists() -> [(&'static str, Wordlist); 8] {
    [
        ("chinese_simplified", Wordlist::ChineseSimplified),
        ("chinese_traditional", Wordlist::ChineseTraditional),
        ("english", Wordlist::English),
        ("french", Wordlist::French),
        ("italian", Wordlist::Italian),
        ("japanese", Wordlist::Japanese),
        ("korean", Wordlist::Korean),
        ("spanish", Wordlist::Spanish),
    ]
}

/// Puts each word first in a 12-word mnemonic (16 bytes of entropy whose top
/// 11 bits are the word's index) and checks it decodes back to that entropy.
fn assert_every_word_decodes_to_its_index(name: &str, list: &[String]) {
    for (index, word) in list.iter().enumerate() {
        let mut entropy = [0u8; 16];
        entropy[0] = (index >> 3) as u8;
        entropy[1] = ((index & 7) as u8) << 5;
        let words = mnemonic_encode(&entropy, list).unwrap();
        assert_eq!(&words[0], word, "{name}: encode put the wrong word first");
        let decoded = mnemonic_decode(&words, list)
            .unwrap_or_else(|e| panic!("{name}: word {index} ({word:?}) failed: {e:?}"));
        assert_eq!(*decoded, entropy, "{name}: word {index} decoded wrongly");
    }
}

#[test]
fn every_word_of_every_list_decodes_to_its_own_index() {
    for (name, wordlist) in all_wordlists() {
        let list = load_wordlist(wordlist);
        assert_eq!(list.len(), 2048, "{name}");
        assert_every_word_decodes_to_its_index(name, &list);
    }
}

#[test]
fn generated_mnemonics_round_trip_in_every_language() {
    for (name, wordlist) in all_wordlists() {
        let list = load_wordlist(wordlist);
        let mut x: u64 = 0x1234_5678_9abc_def0;
        // 12, 15, 18, 21 and 24 words
        for len in [16usize, 20, 24, 28, 32] {
            for _ in 0..20 {
                let entropy: Vec<u8> = (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        (x >> 24) as u8
                    })
                    .collect();
                let words = mnemonic_encode(&entropy, &list).unwrap();
                let decoded = mnemonic_decode(&words, &list)
                    .unwrap_or_else(|e| panic!("{name}, {len} bytes: {e:?}"));
                assert_eq!(*decoded, entropy, "{name}, {len} bytes");
            }
        }
    }
}

#[test]
fn a_word_from_another_list_is_still_rejected() {
    let english = load_wordlist(Wordlist::English);
    let spanish = load_wordlist(Wordlist::Spanish);
    let mut words = mnemonic_encode(&[0u8; 16], &english).unwrap();
    // "ábaco" is Spanish word 0 and not an English word
    words[0] = spanish[0].clone();
    // The lookup must reject it. A lookup that mapped it to some other index
    // would usually be caught by the checksum instead, so that error does
    // not count.
    match mnemonic_decode(&words, &english) {
        Err(ChainGangError::BadArgument(msg)) => {
            assert!(
                !msg.contains("checksum"),
                "rejected by the checksum, not the lookup: {msg}"
            )
        }
        other => panic!("expected BadArgument from the word lookup, got {other:?}"),
    }
}
