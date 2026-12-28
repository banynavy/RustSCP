//! Passwords that WinSCP has encrypted with its Master Password. Only for reading them.
//!
//! The format is the one of AES-256 encrypted ZIP files (`Cryptography.cpp`): salt, ciphertext and the
//! start of an HMAC-SHA1 of the ciphertext. Before that, the password was padded and scrambled.

use aes_gcm::aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aes::{Aes256, Block};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

const SALT_LEN: usize = 16;
const MAC_LEN: usize = 10;
const KEY_LEN: usize = 32;
const ITERATIONS: usize = 1000;
const SHA1_LEN: usize = 20;

/// `SScrambleTable` of WinSCP.
#[rustfmt::skip]
const SCRAMBLE_TABLE: [u8; 256] = [
    0, 223, 235, 233, 240, 185, 88, 102, 22, 130, 27, 53, 79, 125, 66, 201,
    90, 71, 51, 60, 134, 104, 172, 244, 139, 84, 91, 12, 123, 155, 237, 151,
    192, 6, 87, 32, 211, 38, 149, 75, 164, 145, 52, 200, 224, 226, 156, 50,
    136, 190, 232, 63, 129, 209, 181, 120, 28, 99, 168, 94, 198, 40, 238, 112,
    55, 217, 124, 62, 227, 30, 36, 242, 208, 138, 174, 231, 26, 54, 214, 148,
    37, 157, 19, 137, 187, 111, 228, 39, 110, 17, 197, 229, 118, 246, 153, 80,
    21, 128, 69, 117, 234, 35, 58, 67, 92, 7, 132, 189, 5, 103, 10, 15,
    252, 195, 70, 147, 241, 202, 107, 49, 20, 251, 133, 76, 204, 73, 203, 135,
    184, 78, 194, 183, 1, 121, 109, 11, 143, 144, 171, 161, 48, 205, 245, 46,
    31, 72, 169, 131, 239, 160, 25, 207, 218, 146, 43, 140, 127, 255, 81, 98,
    42, 115, 173, 142, 114, 13, 2, 219, 57, 56, 24, 126, 3, 230, 47, 215,
    9, 44, 159, 33, 249, 18, 93, 95, 29, 113, 220, 89, 97, 182, 248, 64,
    68, 34, 4, 82, 74, 196, 213, 165, 179, 250, 108, 254, 59, 14, 236, 175,
    85, 199, 83, 106, 77, 178, 167, 225, 45, 247, 163, 158, 8, 221, 61, 191,
    119, 16, 253, 105, 186, 23, 170, 100, 216, 65, 162, 122, 150, 176, 154, 193,
    206, 222, 188, 152, 210, 243, 96, 41, 86, 180, 101, 177, 166, 141, 212, 116,
];

/// The bytes behind the mark of a password that is under the Master Password, `None` for any other
/// value and for one that is too short to have a password in it.
pub(crate) fn external_payload(value: &str) -> Option<Vec<u8>> {
    // `SimpleEncryptChar` of the flag 0xFF and of the algorithm 0x01. The rest is plain hex.
    let bytes = hex::decode(value.trim()).ok()?;
    let payload = bytes.strip_prefix(&[0xA3, 0x5D])?;
    (payload.len() > SALT_LEN + MAC_LEN).then(|| payload.to_vec())
}

/// Opens a value of `WinSCP.ini`. `None` when it is not under a Master Password, is damaged, or
/// `master` is the wrong one.
pub(crate) fn decrypt(value: &str, master: &str) -> Option<String> {
    let payload = external_payload(value)?;
    let (salt, rest) = payload.split_at(SALT_LEN);
    let (ciphertext, mac) = rest.split_at(rest.len() - MAC_LEN);
    let keys = Keys::derive(master, salt);
    if !keys.authenticate(ciphertext, mac) {
        return None;
    }
    let mut scrambled = Zeroizing::new(ciphertext.to_vec());
    keys.apply_keystream(&mut scrambled);
    unscramble(&scrambled)
}

/// Whether `master` is the Master Password that `MasterPasswordVerifier` was made of: salt, random
/// bytes, and the code of those bytes in encrypted form.
pub(crate) fn is_verifier_of(verifier: &str, master: &str) -> bool {
    let Ok(bytes) = hex::decode(verifier.trim()) else {
        return false;
    };
    if bytes.len() != 2 * SALT_LEN + MAC_LEN {
        return false;
    }
    let (salt, rest) = bytes.split_at(SALT_LEN);
    let (random, mac) = rest.split_at(SALT_LEN);
    let keys = Keys::derive(master, salt);
    let mut encrypted = random.to_vec();
    keys.apply_keystream(&mut encrypted);
    keys.authenticate(&encrypted, mac)
}

/// Keys for the encryption and for the authentication.
struct Keys(Zeroizing<[u8; 2 * KEY_LEN]>);

impl Keys {
    /// PBKDF2 with HMAC-SHA1. WinSCP derives two more bytes, which it does not use.
    fn derive(master: &str, salt: &[u8]) -> Self {
        let keyed = hmac(master.as_bytes());
        let mut keys = Zeroizing::new([0u8; 2 * KEY_LEN]);
        for (number, block) in (1u32..).zip(keys.chunks_mut(SHA1_LEN)) {
            let first = keyed.clone().chain_update(salt).chain_update(number.to_be_bytes());
            let mut round = first.finalize().into_bytes();
            let mut sum = round;
            for _ in 1..ITERATIONS {
                round = keyed.clone().chain_update(round).finalize().into_bytes();
                sum.iter_mut().zip(round).for_each(|(sum, byte)| *sum ^= byte);
            }
            block.copy_from_slice(&sum[..block.len()]);
        }
        Self(keys)
    }

    fn authenticate(&self, ciphertext: &[u8], mac: &[u8]) -> bool {
        hmac(&self.0[KEY_LEN..])
            .chain_update(ciphertext)
            .verify_truncated_left(mac)
            .is_ok()
    }

    /// AES in counter mode; encrypts and decrypts. The counter starts at 1 and is little-endian, which
    /// the usual implementations do not offer.
    fn apply_keystream(&self, data: &mut [u8]) {
        let cipher = Aes256::new((&self.0[..KEY_LEN]).into());
        for (counter, chunk) in (1u64..).zip(data.chunks_mut(16)) {
            let mut block = Block::default();
            block[..8].copy_from_slice(&counter.to_le_bytes());
            cipher.encrypt_block(&mut block);
            chunk.iter_mut().zip(block).for_each(|(byte, key)| *byte ^= key);
        }
    }
}

fn hmac(key: &[u8]) -> HmacSha1 {
    <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC takes keys of any length")
}

/// `UnscramblePassword` of WinSCP: padding without digits, the length as three digits beginning with
/// the ones, and the password.
fn unscramble(scrambled: &[u8]) -> Option<String> {
    let mut last = 31;
    let mut plain = Zeroizing::new(Vec::with_capacity(scrambled.len()));
    for byte in scrambled {
        let index = SCRAMBLE_TABLE.iter().position(|b| b == byte)? as i32;
        let mut value = index - 1 - last % 255;
        if value <= 0 {
            value += 255;
        }
        last = (last + value) % 255 + 1;
        plain.push(value as u8);
    }

    let padding = plain.iter().position(u8::is_ascii_digit)?;
    let (digits, password) = plain[padding..].split_at_checked(3)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let len = digits.iter().rev().fold(0, |len, digit| len * 10 + usize::from(digit - b'0'));
    let total = (len + 3) / 17 * 17 + 17;
    if len != password.len() || total != plain.len() {
        return None;
    }
    String::from_utf8(password.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Computed with a line by line port of `ScramblePassword`, `AES256EncyptWithMAC` and
    // `AES256CreateVerifier` to Python. The table was taken from the source of WinSCP.
    const LONG_MASTER: &str =
        "a master password of more than sixty-four bytes, which HMAC hashes first";
    const VECTORS: [(&str, &str, &str); 6] = [
        (
            "master",
            "s3cret",
            "A35D0102030405060708090A0B0C0D0E0F10042AED4844DFF29303E36BF5835753B60F19B7C7D2B899E2BC3216",
        ),
        // More than one block, and letters of several bytes
        (
            "mật khẩu chính",
            "mật khẩu dài hơn mười bảy byte",
            "A35D0102030405060708090A0B0C0D0E0F1012D8983D09CA135AB0E93DEB837385766FD8844A83A26988209D\
             EE257CB4CF3AA95DD4E4D6998D79605ED11DD0C9530AD80993F1A3D3B3A49039C146DC",
        ),
        // The shortest password, and the first length that gets more padding again
        (
            "master",
            "p",
            "A35DDBC4579AE2B3AB293213F42BB852706E658C8F3BC9480BB495B179CFC5CE41D4E3ED616107D6A73C97DF20",
        ),
        (
            "master",
            "12345678901234",
            "A35DBA76992A6079074311285334177DDDA514091C6A26FD57533095848D8FE403CEAAFC2F18FAB8E277E05C\
             1AF750FF161695B4C7312733C8263C339636",
        ),
        (
            LONG_MASTER,
            "s3cret",
            "A35DCC4EFC6AE0D270FD4816CCEEA255E959A4C887AA2AEA96313D4B776CB73E30815993A2D1B27482F2BFBFA9",
        ),
        // `BytesToHex` writes capitals, but `HexToBytes` reads small letters as well.
        (
            "master",
            "pw",
            "a35ddc90cf07de907ccc64636ceddb38e55216a2f517550cc01eb836b7eaa7b4194af144c061ed24cd3cdba9aa",
        ),
    ];
    const VERIFIERS: [(&str, &str); 4] = [
        (
            "master",
            "0102030405060708090A0B0C0D0E0F10202122232425262728292A2B2C2D2E2FD422CAEDD04820897CDE",
        ),
        (
            "mật khẩu chính",
            "0102030405060708090A0B0C0D0E0F10202122232425262728292A2B2C2D2E2F02A83773BF1F8ADA514C",
        ),
        (
            "master",
            "D109B006E6D7F49E31145866AA5B589BED68B5515855537AB29028C7975D75CBD9EED6FE65EB6C6063D2",
        ),
        (
            LONG_MASTER,
            "966AF28110260703F8C0577EB7BDBE16C4FA968A1F153361523D4A5B24CCBFC6523C48DDB328F231144D",
        ),
    ];

    #[test]
    fn passwords_open_with_the_right_master_password_only() {
        for (master, password, value) in VECTORS {
            assert_eq!(decrypt(value, master).as_deref(), Some(password));
            for wrong in ["", "Master", "master ", &master[1..]] {
                assert_eq!(decrypt(value, wrong), None, "{password} with {wrong}");
            }
        }
    }

    #[test]
    fn verifier_tells_the_right_master_password() {
        for (master, verifier) in VERIFIERS {
            assert!(is_verifier_of(verifier, master));
            assert!(!is_verifier_of(verifier, &format!("{master}x")));
            assert!(!is_verifier_of(&verifier[2..], master));
        }
        assert!(!is_verifier_of("", "") && !is_verifier_of("no hex", "master"));
    }

    #[test]
    fn damaged_values_do_not_open() {
        let value = VECTORS[0].2;
        for len in 0..value.len() {
            assert_eq!(decrypt(&value[..len], "master"), None, "{len}");
        }
        for at in [4, 40, 88] {
            let mut changed = value.to_string();
            changed.replace_range(at..at + 1, if &value[at..=at] == "0" { "1" } else { "0" });
            assert_eq!(decrypt(&changed, "master"), None, "{at}");
        }
        for value in ["", "A35D", "a35dzz", "ớ", "A35C"] {
            assert_eq!(external_payload(value), None, "{value}");
        }
        // What a right code cannot rule out: something else was encrypted.
        for scrambled in [&b""[..], b"\0", b"abc", &[0; 40], &SCRAMBLE_TABLE] {
            assert_eq!(unscramble(scrambled), None);
        }
    }
}
