//! Names of files on servers that are not UTF-8.
//!
//! Such a name is kept byte by byte, so that the file can be opened, renamed and deleted. A byte
//! that is not a part of valid UTF-8 becomes a character of a private range. Nothing else uses that
//! range, and a name that has such characters itself is changed in the same way, so every name can
//! be turned back.

use std::borrow::Cow;

/// Added to a byte from 0x80 to 0xFF.
const RAW_BYTE: u32 = 0x10_FE00;

fn raw_char(byte: u8) -> char {
    char::from_u32(RAW_BYTE + u32::from(byte)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

fn raw_byte(c: char) -> Option<u8> {
    let byte = u32::from(c).checked_sub(RAW_BYTE)?;
    u8::try_from(byte).ok().filter(|byte| *byte >= 0x80)
}

/// Text for the bytes of a name or of a path.
pub fn decode_name(bytes: &[u8]) -> String {
    let mut name = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if raw_byte(c).is_some() {
                name.extend(c.encode_utf8(&mut [0; 4]).bytes().map(raw_char));
            } else {
                name.push(c);
            }
        }
        name.extend(chunk.invalid().iter().map(|byte| raw_char(*byte)));
    }
    name
}

/// The bytes that [`decode_name`] has got.
pub fn encode_name(name: &str) -> Cow<'_, [u8]> {
    if !has_raw_bytes(name) {
        return Cow::Borrowed(name.as_bytes());
    }
    let mut bytes = Vec::with_capacity(name.len());
    for c in name.chars() {
        match raw_byte(c) {
            Some(byte) => bytes.push(byte),
            None => bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Cow::Owned(bytes)
}

/// Whether the name is not UTF-8 on the server.
pub fn has_raw_bytes(name: &str) -> bool {
    name.chars().any(|c| raw_byte(c).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_can_be_turned_back() {
        let raw_in_utf8 = "\u{10FE80}\u{10FEFF}".as_bytes();
        let names: [&[u8]; 7] = [
            b"plain.txt",
            "Báo cáo – đã duyệt.txt".as_bytes(),
            b"\xb2\xe2\xca\xd4.txt",
            b"a\xff/b\x80c",
            "ế\u{1F600}".as_bytes(),
            raw_in_utf8,
            b"\xf4\x8f\xb9",
        ];
        for name in names {
            assert_eq!(encode_name(&decode_name(name)).as_ref(), name, "{name:?}");
        }
        for byte in 0x80..=0xff_u8 {
            assert_eq!(encode_name(&decode_name(&[b'a', byte])).as_ref(), [b'a', byte]);
        }
    }

    #[test]
    fn utf8_stays_as_it_is() {
        let name = "Tệp thử 测试.txt";
        assert_eq!(decode_name(name.as_bytes()), name);
        assert!(!has_raw_bytes(name) && matches!(encode_name(name), Cow::Borrowed(_)));
        assert!(has_raw_bytes(&decode_name(b"\xb2\xe2")));
        // Separators and dots keep their meaning.
        assert_eq!(decode_name(b"/a/\xb2.txt").rsplit('/').next().unwrap().len(), 4 + 4);
    }
}
