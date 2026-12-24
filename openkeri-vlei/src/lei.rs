//! The form of a legal entity identifier (LEI), after ISO 17442-1.

/// Whether `text` is written as an LEI: 18 capital letters and digits, then two check digits
/// that hold (ISO/IEC 7064, MOD 97-10). It does not say that the LEI was issued, or is active.
pub fn is_lei(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 20
        || !bytes[..18]
            .iter()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        || !bytes[18..].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    // Each letter counts as a number of two digits, A as 10 to Z as 35. 00, 01 and 99 leave the
    // same remainder as 97, 98 and 02, which are the check digits the standard's method gives.
    let remainder = bytes.iter().fold(0u32, |sum, b| match b {
        b'0'..=b'9' => (sum * 10 + u32::from(b - b'0')) % 97,
        _ => (sum * 100 + u32::from(b - b'A') + 10) % 97,
    });
    remainder == 1 && !matches!(&bytes[18..], b"00" | b"01" | b"99")
}
