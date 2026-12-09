use core::fmt;

/// The library's error set (FD §6, plus the generator failure required by FD §7).
///
/// [`Error::OpenFailed`] deliberately does not say why opening failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// The purpose is empty, longer than 255 bytes or not printable ASCII (`0x20..=0x7e`).
    InvalidPurpose,
    /// A key has the wrong length, or a public key fails its content checks (FD §6).
    InvalidKey,
    /// The first two bytes are not a built suite for this operation.
    UnsupportedSuite,
    /// The message is too short or has the wrong length for its suite.
    Malformed,
    /// Any failure to open a sealed message.
    OpenFailed,
    /// Either half of a composite signature does not verify.
    VerifyFailed,
    /// The operating system random generator failed (FD §7: an error, never a default).
    RandomnessUnavailable,
    /// A requested secret length is outside 16 to 64 bytes (export operations only).
    InvalidLength,
}

impl Error {
    /// The stable name of the error, as used in the vector files (`vectors/README.md`).
    pub fn name(self) -> &'static str {
        match self {
            Error::InvalidPurpose => "InvalidPurpose",
            Error::InvalidKey => "InvalidKey",
            Error::UnsupportedSuite => "UnsupportedSuite",
            Error::Malformed => "Malformed",
            Error::OpenFailed => "OpenFailed",
            Error::VerifyFailed => "VerifyFailed",
            Error::RandomnessUnavailable => "RandomnessUnavailable",
            Error::InvalidLength => "InvalidLength",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Error::InvalidPurpose => "invalid purpose label",
            Error::InvalidKey => "invalid key",
            Error::UnsupportedSuite => "unsupported suite",
            Error::Malformed => "malformed input",
            Error::OpenFailed => "open failed",
            Error::VerifyFailed => "signature verification failed",
            Error::RandomnessUnavailable => "random generator unavailable",
            Error::InvalidLength => "invalid secret length",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Error {}
