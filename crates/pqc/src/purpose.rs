use crate::Error;

/// Checks a purpose label (FD §5, §6): 1 to 255 bytes, each printable ASCII `0x20..=0x7e`.
///
/// Returns the length as the single byte used in the HPKE `aad` and the composite `ctx`.
pub(crate) fn check(purpose: &[u8]) -> Result<u8, Error> {
    let len = u8::try_from(purpose.len()).map_err(|_| Error::InvalidPurpose)?;
    if len == 0 || !purpose.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(Error::InvalidPurpose);
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        assert_eq!(check(b"a"), Ok(1));
        assert_eq!(check(&[b'x'; 255]), Ok(255));
        assert_eq!(check(&[b'x'; 256]), Err(Error::InvalidPurpose));
        assert_eq!(check(b""), Err(Error::InvalidPurpose));
        assert_eq!(check(b" ~"), Ok(2));
        for bad in [0x00u8, 0x1f, 0x7f, 0x80, 0xff] {
            assert_eq!(
                check(&[b'a', bad]),
                Err(Error::InvalidPurpose),
                "byte {bad:#x}"
            );
        }
    }
}
