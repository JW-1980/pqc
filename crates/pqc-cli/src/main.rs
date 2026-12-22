//! `pqc`: command-line tool around the `pqc` core (functional design §8, gap G3).
//!
//! Every command calls exactly one public function of the core. Private keys are only ever
//! read from and written to files, never printed: a new private key goes to a file created
//! with mode 0600 (on Unix) that must not exist yet. Run `pqc help` for the commands.
//!
//! Exit codes: 0 success; 1 the operation was refused (`OpenFailed`, `VerifyFailed`, or a
//! public key that fails `check-public-key`); 2 usage, I/O or any other error.

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::process::ExitCode;

use base64::Engine as _;
use zeroize::Zeroizing;

const USAGE: &str = "\
usage: pqc <command> [options]

commands:
  kem-keygen        --secret-out FILE [--public-out FILE]
  sig-keygen        --secret-out FILE [--public-out FILE]
  public-key        --secret FILE [--public-out FILE]
  check-public-key  --public FILE
  key-id            --public FILE
  seal              --public FILE --purpose P [--aad TEXT | --aad-file FILE] [--in FILE] [--out FILE]
  open              --secret FILE --purpose P [--aad TEXT | --aad-file FILE] [--in FILE] [--out FILE [--force]]
  sign              --secret FILE --purpose P [--in FILE] [--out FILE]
  verify            --public FILE --purpose P --signature FILE [--in FILE]
  help

options:
  --key-format raw|hex|base64   encoding of key files read and written (default raw)
  --format raw|hex|base64       encoding of sealed messages and signatures (default raw)

Messages, plaintext and aad files are raw bytes. --in and --out default to standard input
and output ('-' means the same). Private keys are never printed: --secret-out is required,
and the file is created with mode 0600 and must not exist. A private key of 32 bytes is a
seal key (MLKEM1024-P384), of 114 bytes a signing key (MLDSA87-ECDSA-P521-SHA512).
key-id prints the key id in hex. open --out creates the plaintext file with mode 0600 and
refuses an existing file; --force (a flag without a value) truncates an existing file and
sets its mode to 0600 first. On Windows no access control list is set.

exit codes: 0 ok, 1 refused (OpenFailed, VerifyFailed, invalid public key), 2 other errors";

/// An error with the exit code it maps to.
#[derive(Debug)]
enum Failure {
    Usage(String),
    Io(String),
    Pqc(pqc::Error),
}

impl Failure {
    fn code(&self) -> u8 {
        match self {
            Failure::Pqc(
                pqc::Error::OpenFailed | pqc::Error::VerifyFailed | pqc::Error::InvalidKey,
            ) => 1,
            _ => 2,
        }
    }
}

impl From<pqc::Error> for Failure {
    fn from(e: pqc::Error) -> Self {
        Failure::Pqc(e)
    }
}

type Result<T> = std::result::Result<T, Failure>;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Format {
    Raw,
    Hex,
    Base64,
}

impl Format {
    fn parse(s: &str) -> Result<Format> {
        match s {
            "raw" => Ok(Format::Raw),
            "hex" => Ok(Format::Hex),
            "base64" => Ok(Format::Base64),
            other => Err(Failure::Usage(format!(
                "unknown format '{other}' (raw, hex or base64)"
            ))),
        }
    }

    fn encode(self, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Format::Raw => bytes.to_vec(),
            Format::Hex => format!("{}\n", hex::encode(bytes)).into_bytes(),
            Format::Base64 => format!(
                "{}\n",
                base64::engine::general_purpose::STANDARD.encode(bytes)
            )
            .into_bytes(),
        })
    }

    /// Decodes; hex and base64 may have surrounding ASCII whitespace (a trailing newline).
    fn decode(self, data: &[u8], what: &str) -> Result<Zeroizing<Vec<u8>>> {
        let text = || data.trim_ascii();
        let bad = |kind: &str| Failure::Usage(format!("{what} is not valid {kind}"));
        Ok(Zeroizing::new(match self {
            Format::Raw => data.to_vec(),
            Format::Hex => hex::decode(text()).map_err(|_| bad("hex"))?,
            Format::Base64 => base64::engine::general_purpose::STANDARD
                .decode(text())
                .map_err(|_| bad("base64"))?,
        }))
    }
}

/// Options that are flags: they take no value.
const FLAGS: &[&str] = &["force"];

/// Parsed `--name value` options and `--flag` flags; each may occur once.
struct Options {
    pairs: Vec<(String, String)>,
    used: Vec<String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Options> {
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let Some(name) = arg.strip_prefix("--") else {
                return Err(Failure::Usage(format!("unexpected argument '{arg}'")));
            };
            let value = if FLAGS.contains(&name) {
                String::new()
            } else {
                it.next()
                    .ok_or_else(|| Failure::Usage(format!("--{name} needs a value")))?
                    .clone()
            };
            if pairs.iter().any(|(n, _)| n == name) {
                return Err(Failure::Usage(format!("--{name} given twice")));
            }
            pairs.push((name.to_string(), value));
        }
        Ok(Options {
            pairs,
            used: Vec::new(),
        })
    }

    fn get(&mut self, name: &str) -> Option<String> {
        self.used.push(name.to_string());
        self.pairs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }

    /// True if the flag `--name` was given.
    fn flag(&mut self, name: &str) -> bool {
        self.get(name).is_some()
    }

    fn required(&mut self, name: &str) -> Result<String> {
        self.get(name)
            .ok_or_else(|| Failure::Usage(format!("--{name} is required")))
    }

    fn format(&mut self, name: &str) -> Result<Format> {
        self.get(name)
            .map_or(Ok(Format::Raw), |v| Format::parse(&v))
    }

    /// Refuses options the command does not know (call after all `get`s).
    fn finish(&self) -> Result<()> {
        for (name, _) in &self.pairs {
            if !self.used.contains(name) {
                return Err(Failure::Usage(format!(
                    "unknown option --{name} for this command"
                )));
            }
        }
        Ok(())
    }
}

fn read_file(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    File::open(path)
        .and_then(|mut f| f.read_to_end(&mut out))
        .map_err(|e| Failure::Io(format!("cannot read {path}: {e}")))?;
    Ok(out)
}

fn read_input(path: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    match path {
        None | Some("-") => {
            let mut out = Zeroizing::new(Vec::new());
            io::stdin()
                .read_to_end(&mut out)
                .map_err(|e| Failure::Io(format!("cannot read standard input: {e}")))?;
            Ok(out)
        }
        Some(p) => read_file(p),
    }
}

fn write_output(path: Option<&str>, bytes: &[u8]) -> Result<()> {
    match path {
        None | Some("-") => {
            let mut out = io::stdout().lock();
            out.write_all(bytes)
                .and_then(|()| out.flush())
                .map_err(|e| Failure::Io(format!("cannot write standard output: {e}")))
        }
        Some(p) => {
            std::fs::write(p, bytes).map_err(|e| Failure::Io(format!("cannot write {p}: {e}")))
        }
    }
}

/// Creates a new file readable only by its owner (0600 on Unix) and writes the secret.
/// Refuses an existing file, so a key is never overwritten and never written through a
/// pre-existing file with wider permissions.
fn write_secret(path: &str, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| Failure::Io(format!("cannot create {path}: {e}")))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| Failure::Io(format!("cannot write {path}: {e}")))
}

/// Writes decrypted plaintext (review L5-7): to standard output, or to a file created with
/// mode 0600 (on Unix) that must not exist yet. With `force`, an existing file is truncated
/// and its mode set to 0600 before anything is written. On Windows no ACL is set.
fn write_plaintext(path: Option<&str>, bytes: &[u8], force: bool) -> Result<()> {
    let p = match path {
        None | Some("-") => return write_output(None, bytes),
        Some(p) => p,
    };
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(p)
        .map_err(|e| Failure::Io(format!("cannot create {p}: {e} (use --force to overwrite)")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Failure::Io(format!("cannot set the mode of {p}: {e}")))?;
    }
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| Failure::Io(format!("cannot write {p}: {e}")))
}

fn read_key(path: &str, format: Format, what: &str) -> Result<Zeroizing<Vec<u8>>> {
    format.decode(&read_file(path)?, what)
}

fn aad(opts: &mut Options) -> Result<Zeroizing<Vec<u8>>> {
    match (opts.get("aad"), opts.get("aad-file")) {
        (Some(_), Some(_)) => Err(Failure::Usage("give --aad or --aad-file, not both".into())),
        (Some(text), None) => Ok(Zeroizing::new(text.into_bytes())),
        (None, Some(path)) => read_file(&path),
        (None, None) => Ok(Zeroizing::new(Vec::new())),
    }
}

fn keygen(opts: &mut Options, sig: bool) -> Result<()> {
    let secret_out = opts.get("secret-out").ok_or_else(|| {
        Failure::Usage("--secret-out FILE is required: private keys are never printed".into())
    })?;
    let public_out = opts.get("public-out");
    let kf = opts.format("key-format")?;
    opts.finish()?;
    let (secret, public) = if sig {
        let (s, p) = pqc::sig_generate()?;
        (Zeroizing::new(s.as_bytes().to_vec()), p)
    } else {
        let (s, p) = pqc::kem_generate()?;
        (Zeroizing::new(s.as_bytes().to_vec()), p)
    };
    write_secret(&secret_out, &kf.encode(&secret))?;
    write_output(public_out.as_deref(), &kf.encode(&public))
}

fn public_key(opts: &mut Options) -> Result<()> {
    let kf = opts.format("key-format")?;
    let secret = read_key(&opts.required("secret")?, kf, "the private key")?;
    let public_out = opts.get("public-out");
    opts.finish()?;
    let public = match secret.len() {
        pqc::suites::SEAL_PRIVATE_KEY_LEN => pqc::kem_public_key(&secret)?,
        pqc::suites::SIG_PRIVATE_KEY_LEN => pqc::sig_public_key(&secret)?,
        _ => return Err(pqc::Error::InvalidKey.into()),
    };
    write_output(public_out.as_deref(), &kf.encode(&public))
}

fn check_public_key(opts: &mut Options) -> Result<()> {
    let kf = opts.format("key-format")?;
    let public = read_key(&opts.required("public")?, kf, "the public key")?;
    opts.finish()?;
    let kind = match public.len() {
        pqc::suites::SEAL_PUBLIC_KEY_LEN => {
            pqc::check_kem_public_key(&public)?;
            "seal"
        }
        pqc::suites::SIG_PUBLIC_KEY_LEN => {
            pqc::check_sig_public_key(&public)?;
            "signature"
        }
        _ => return Err(pqc::Error::InvalidKey.into()),
    };
    write_output(None, format!("valid {kind} public key\n").as_bytes())
}

fn key_id(opts: &mut Options) -> Result<()> {
    let kf = opts.format("key-format")?;
    let public = read_key(&opts.required("public")?, kf, "the public key")?;
    opts.finish()?;
    let id = pqc::key_id(&public)?;
    write_output(None, format!("{}\n", hex::encode(id)).as_bytes())
}

fn seal(opts: &mut Options) -> Result<()> {
    let kf = opts.format("key-format")?;
    let f = opts.format("format")?;
    let public = read_key(&opts.required("public")?, kf, "the public key")?;
    let purpose = opts.required("purpose")?;
    let aad = aad(opts)?;
    let (input, output) = (opts.get("in"), opts.get("out"));
    opts.finish()?;
    let plaintext = read_input(input.as_deref())?;
    let sealed = pqc::seal(&public, purpose.as_bytes(), &aad, &plaintext)?;
    write_output(output.as_deref(), &f.encode(&sealed))
}

fn open(opts: &mut Options) -> Result<()> {
    let kf = opts.format("key-format")?;
    let f = opts.format("format")?;
    let seed = read_key(&opts.required("secret")?, kf, "the private key")?;
    let purpose = opts.required("purpose")?;
    let aad = aad(opts)?;
    let (input, output, force) = (opts.get("in"), opts.get("out"), opts.flag("force"));
    opts.finish()?;
    if force && output.as_deref().is_none_or(|o| o == "-") {
        return Err(Failure::Usage("--force needs --out FILE".into()));
    }
    let sealed = f.decode(&read_input(input.as_deref())?, "the sealed message")?;
    let plaintext = pqc::open(&seed, purpose.as_bytes(), &aad, &sealed)?;
    write_plaintext(output.as_deref(), &plaintext, force)
}

fn sign(opts: &mut Options) -> Result<()> {
    let kf = opts.format("key-format")?;
    let f = opts.format("format")?;
    let private = read_key(&opts.required("secret")?, kf, "the private key")?;
    let purpose = opts.required("purpose")?;
    let (input, output) = (opts.get("in"), opts.get("out"));
    opts.finish()?;
    let message = read_input(input.as_deref())?;
    let signature = pqc::sign(&private, purpose.as_bytes(), &message)?;
    write_output(output.as_deref(), &f.encode(&signature))
}

fn verify(opts: &mut Options) -> Result<()> {
    let kf = opts.format("key-format")?;
    let f = opts.format("format")?;
    let public = read_key(&opts.required("public")?, kf, "the public key")?;
    let purpose = opts.required("purpose")?;
    let signature = f.decode(&read_file(&opts.required("signature")?)?, "the signature")?;
    let input = opts.get("in");
    opts.finish()?;
    let message = read_input(input.as_deref())?;
    pqc::verify(&public, purpose.as_bytes(), &message, &signature)?;
    write_output(None, b"signature valid\n")
}

fn run(args: &[String]) -> Result<()> {
    let Some((command, rest)) = args.split_first() else {
        return Err(Failure::Usage("no command given".into()));
    };
    if matches!(command.as_str(), "help" | "--help" | "-h") {
        return write_output(None, format!("{USAGE}\n").as_bytes());
    }
    let mut opts = Options::parse(rest)?;
    match command.as_str() {
        "kem-keygen" => keygen(&mut opts, false),
        "sig-keygen" => keygen(&mut opts, true),
        "public-key" => public_key(&mut opts),
        "check-public-key" => check_public_key(&mut opts),
        "key-id" => key_id(&mut opts),
        "seal" => seal(&mut opts),
        "open" => open(&mut opts),
        "sign" => sign(&mut opts),
        "verify" => verify(&mut opts),
        other => Err(Failure::Usage(format!("unknown command '{other}'"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            match &failure {
                Failure::Usage(m) => eprintln!("pqc: {m}\n\n{USAGE}"),
                Failure::Io(m) => eprintln!("pqc: {m}"),
                Failure::Pqc(e) => eprintln!("pqc: {}: {e}", e.name()),
            }
            ExitCode::from(failure.code())
        }
    }
}
