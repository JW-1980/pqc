//! End-to-end tests of the `pqc` binary: every command, every encoding, file modes, the
//! refusal to print or overwrite private keys, exit codes, and agreement with the library
//! and with the contract vectors.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

fn dir() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "pqc-cli-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pqc(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqc"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    // A usage error makes the binary exit without reading stdin, which can break the pipe
    // before the write; the caller still checks the exit status and output.
    if let Err(e) = child.stdin.take().unwrap().write_all(stdin) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{args:?}: {e}");
    }
    child.wait_with_output().unwrap()
}

fn ok(args: &[&str], stdin: &[u8]) -> Vec<u8> {
    let out = pqc(args, stdin);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn seal_open_round_trip_in_every_format() {
    for format in ["raw", "hex", "base64"] {
        let d = dir();
        let (sk, pk) = (d.join("kem.key"), d.join("kem.pub"));
        let printed = ok(
            &[
                "kem-keygen",
                "--secret-out",
                s(&sk),
                "--public-out",
                s(&pk),
                "--key-format",
                format,
            ],
            b"",
        );
        assert!(
            printed.is_empty(),
            "nothing on stdout when --public-out is given"
        );
        let sealed = ok(
            &[
                "seal",
                "--public",
                s(&pk),
                "--purpose",
                "t/cli/v1",
                "--aad",
                "hdr",
                "--key-format",
                format,
                "--format",
                format,
            ],
            b"hello world",
        );
        let sealed_file = d.join("msg.sealed");
        std::fs::write(&sealed_file, &sealed).unwrap();
        let plain = ok(
            &[
                "open",
                "--secret",
                s(&sk),
                "--purpose",
                "t/cli/v1",
                "--aad",
                "hdr",
                "--in",
                s(&sealed_file),
                "--key-format",
                format,
                "--format",
                format,
            ],
            b"",
        );
        assert_eq!(plain, b"hello world", "{format}");
        // Wrong aad: refused with exit code 1 and the error name.
        let out = pqc(
            &[
                "open",
                "--secret",
                s(&sk),
                "--purpose",
                "t/cli/v1",
                "--in",
                s(&sealed_file),
                "--key-format",
                format,
                "--format",
                format,
            ],
            b"",
        );
        assert_eq!(code(&out), 1);
        assert!(String::from_utf8_lossy(&out.stderr).contains("OpenFailed"));
    }
}

#[test]
fn sign_verify_round_trip_and_refusal() {
    let d = dir();
    let (sk, pk, sig) = (d.join("sig.key"), d.join("sig.pub"), d.join("m.sig"));
    let pk_bytes = ok(&["sig-keygen", "--secret-out", s(&sk)], b"");
    assert_eq!(pk_bytes.len(), 2725, "public key on stdout");
    std::fs::write(&pk, &pk_bytes).unwrap();
    ok(
        &[
            "sign",
            "--secret",
            s(&sk),
            "--purpose",
            "t/cli/v1",
            "--out",
            s(&sig),
            "--format",
            "base64",
        ],
        b"msg",
    );
    let out = ok(
        &[
            "verify",
            "--public",
            s(&pk),
            "--purpose",
            "t/cli/v1",
            "--signature",
            s(&sig),
            "--format",
            "base64",
        ],
        b"msg",
    );
    assert_eq!(out, b"signature valid\n");
    for (purpose, msg) in [("t/cli/v2", &b"msg"[..]), ("t/cli/v1", b"msh")] {
        let out = pqc(
            &[
                "verify",
                "--public",
                s(&pk),
                "--purpose",
                purpose,
                "--signature",
                s(&sig),
                "--format",
                "base64",
            ],
            msg,
        );
        assert_eq!(code(&out), 1);
        assert!(String::from_utf8_lossy(&out.stderr).contains("VerifyFailed"));
    }
    // The library verifies the CLI's signature.
    let raw = base64_decode(&std::fs::read(&sig).unwrap());
    assert_eq!(pqc::verify(&pk_bytes, b"t/cli/v1", b"msg", &raw), Ok(()));
}

fn base64_decode(text: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim_ascii())
        .unwrap()
}

#[cfg(unix)]
#[test]
fn private_keys_are_0600_and_never_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir();
    let sk = d.join("k");
    ok(
        &[
            "kem-keygen",
            "--secret-out",
            s(&sk),
            "--public-out",
            s(&d.join("p")),
        ],
        b"",
    );
    let mode = std::fs::metadata(&sk).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let before = std::fs::read(&sk).unwrap();
    let out = pqc(&["sig-keygen", "--secret-out", s(&sk)], b"");
    assert_eq!(code(&out), 2);
    assert_eq!(
        std::fs::read(&sk).unwrap(),
        before,
        "existing key untouched"
    );
}

/// Review L5-7: `open --out` creates the plaintext file with mode 0600, refuses an existing
/// file, and overwrites only with `--force` (which also narrows the mode to 0600).
#[cfg(unix)]
#[test]
fn open_out_is_0600_and_not_overwritten_without_force() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir();
    let (sk, pk) = (d.join("k"), d.join("p"));
    ok(
        &["kem-keygen", "--secret-out", s(&sk), "--public-out", s(&pk)],
        b"",
    );
    let sealed = ok(
        &["seal", "--public", s(&pk), "--purpose", "t/cli/v1"],
        b"secret text",
    );
    let sealed_file = d.join("m");
    std::fs::write(&sealed_file, &sealed).unwrap();
    let out_file = d.join("plain");
    let open = |extra: &[&str]| {
        let mut args = vec![
            "open",
            "--secret",
            s(&sk),
            "--purpose",
            "t/cli/v1",
            "--in",
            s(&sealed_file),
            "--out",
            s(&out_file),
        ];
        args.extend_from_slice(extra);
        pqc(&args, b"")
    };
    assert_eq!(code(&open(&[])), 0);
    assert_eq!(std::fs::read(&out_file).unwrap(), b"secret text");
    let mode = std::fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // An existing file is refused and left untouched.
    std::fs::write(&out_file, b"old").unwrap();
    std::fs::set_permissions(&out_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = open(&[]);
    assert_eq!(code(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--force"));
    assert_eq!(std::fs::read(&out_file).unwrap(), b"old");
    // --force overwrites and narrows the mode to 0600.
    assert_eq!(code(&open(&["--force"])), 0);
    assert_eq!(std::fs::read(&out_file).unwrap(), b"secret text");
    let mode = std::fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // --force without --out is a usage error.
    let out = pqc(
        &[
            "open",
            "--secret",
            s(&sk),
            "--purpose",
            "t/cli/v1",
            "--in",
            s(&sealed_file),
            "--force",
        ],
        b"",
    );
    assert_eq!(code(&out), 2);
}

#[test]
fn private_keys_are_never_printed() {
    for cmd in ["kem-keygen", "sig-keygen"] {
        let out = pqc(&[cmd], b"");
        assert_eq!(code(&out), 2);
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("never printed"));
    }
    // public-key prints only the public key.
    let d = dir();
    let sk = d.join("k");
    let pk = ok(&["sig-keygen", "--secret-out", s(&sk)], b"");
    let secret = std::fs::read(&sk).unwrap();
    assert_eq!(ok(&["public-key", "--secret", s(&sk)], b""), pk);
    assert_eq!(pqc::sig_public_key(&secret).unwrap(), pk);
}

#[test]
fn public_key_key_id_and_check_agree_with_the_library() {
    let d = dir();
    let sk = d.join("k");
    std::fs::write(&sk, hex::encode([7u8; 32])).unwrap();
    let pk_hex = ok(
        &["public-key", "--secret", s(&sk), "--key-format", "hex"],
        b"",
    );
    let expected = pqc::kem_public_key(&[7u8; 32]).unwrap();
    assert_eq!(
        String::from_utf8(pk_hex.clone()).unwrap(),
        format!("{}\n", hex::encode(&expected))
    );
    let pk = d.join("p");
    std::fs::write(&pk, &pk_hex).unwrap();
    let id = ok(&["key-id", "--public", s(&pk), "--key-format", "hex"], b"");
    assert_eq!(
        String::from_utf8(id).unwrap(),
        format!("{}\n", hex::encode(pqc::key_id(&expected).unwrap()))
    );
    assert_eq!(
        ok(
            &[
                "check-public-key",
                "--public",
                s(&pk),
                "--key-format",
                "hex"
            ],
            b""
        ),
        b"valid seal public key\n"
    );
    // A P-384 part that is not a curve point (all zero after the 0x04 tag): refused with
    // exit code 1.
    let mut bad = expected.clone();
    bad[1569..].fill(0);
    std::fs::write(&pk, &bad).unwrap();
    let out = pqc(&["check-public-key", "--public", s(&pk)], b"");
    assert_eq!(code(&out), 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("InvalidKey"));
}

/// The CLI opens a seal success case of vectors/pqc-v2.json and verifies its signatures.
#[test]
fn contract_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/pqc-v2.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let d = dir();
    let unhex = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "open/hello")
        .unwrap();
    let i = &case["inputs"];
    std::fs::write(d.join("seed"), unhex(&i["seed"])).unwrap();
    std::fs::write(d.join("sealed"), unhex(&i["sealed"])).unwrap();
    std::fs::write(d.join("aad"), unhex(&i["aad"])).unwrap();
    let purpose = String::from_utf8(unhex(&i["purpose"])).unwrap();
    let plain = ok(
        &[
            "open",
            "--secret",
            s(&d.join("seed")),
            "--purpose",
            &purpose,
            "--aad-file",
            s(&d.join("aad")),
            "--in",
            s(&d.join("sealed")),
        ],
        b"",
    );
    assert_eq!(plain, unhex(&case["expected"]["output"]));
    for sig in v["signatures"].as_array().unwrap() {
        std::fs::write(d.join("pk"), unhex(&sig["public_key"])).unwrap();
        std::fs::write(d.join("sig"), unhex(&sig["signature"])).unwrap();
        let purpose = String::from_utf8(unhex(&sig["purpose"])).unwrap();
        ok(
            &[
                "verify",
                "--public",
                s(&d.join("pk")),
                "--purpose",
                &purpose,
                "--signature",
                s(&d.join("sig")),
            ],
            &unhex(&sig["message"]),
        );
    }
}

#[test]
fn usage_errors() {
    for args in [
        &[][..],
        &["frobnicate"],
        &["seal", "--purpose"],
        &["key-id", "--public", "x", "--public", "y"],
        &["key-id", "--bogus", "1"],
        &["seal", "--public", "/nonexistent", "--purpose", "p/q/v1"],
        &["seal", "--format", "pem", "--public", "x", "--purpose", "p"],
    ] {
        let out = pqc(args, b"");
        assert_eq!(code(&out), 2, "{args:?}");
        assert!(out.stdout.is_empty());
    }
    let d = dir();
    let pk = d.join("p");
    std::fs::write(&pk, pqc::kem_public_key(&[1; 32]).unwrap()).unwrap();
    let out = pqc(&["seal", "--public", s(&pk), "--purpose", ""], b"x");
    assert_eq!(code(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("InvalidPurpose"));
    let out = pqc(
        &[
            "seal",
            "--public",
            s(&pk),
            "--purpose",
            "p",
            "--aad",
            "a",
            "--aad-file",
            "b",
        ],
        b"x",
    );
    assert_eq!(code(&out), 2);
    assert!(ok(&["help"], b"").starts_with(b"usage: pqc"));
}
