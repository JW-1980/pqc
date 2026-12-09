//! Cross-implementation helper for the PHP package (FD §9.3): the PHP tests seal and verify,
//! this program opens, signs and verifies with the Rust core.
//!
//! Build: `cargo build -p pqc --example interop`
//!
//! One request per line, as arguments or on stdin (one request per input line):
//!
//! ```text
//! open   <seed> <purpose> <aad> <sealed>        -> ok <plaintext>
//! sign   <private_key> <purpose> <message>      -> ok <signature>
//! verify <public_key> <purpose> <message> <sig> -> ok
//! ```
//!
//! Every argument is lower-case hex; `-` stands for the empty byte string. A failing
//! operation prints `error <Name>` with the stable error name (`pqc::Error::name`). A
//! request that cannot be parsed prints `usage <reason>`. With arguments the exit code is
//! 0 for `ok`, 1 for `error` and 2 for `usage`; on stdin it is always 0 and every line
//! gets exactly one answer line. Only public pqc functions are called (no `hazmat`).

use std::io::{self, BufRead, Write};

fn unhex(arg: &str) -> Result<Vec<u8>, String> {
    if arg == "-" {
        return Ok(Vec::new());
    }
    hex::decode(arg).map_err(|e| format!("bad hex: {e}"))
}

fn hexout(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_string()
    } else {
        hex::encode(bytes)
    }
}

/// Runs one request. `Ok(line)` is the answer; `Err` is a usage problem.
fn run(words: &[&str]) -> Result<String, String> {
    let (op, args) = words.split_first().ok_or("empty request")?;
    let args = args
        .iter()
        .map(|a| unhex(a))
        .collect::<Result<Vec<_>, _>>()?;
    let result = match (*op, args.as_slice()) {
        ("open", [seed, purpose, aad, sealed]) => {
            pqc::open(seed, purpose, aad, sealed).map(|pt| format!("ok {}", hexout(&pt)))
        }
        ("sign", [private, purpose, message]) => {
            pqc::sign(private, purpose, message).map(|sig| format!("ok {}", hexout(&sig)))
        }
        ("verify", [public, purpose, message, signature]) => {
            pqc::verify(public, purpose, message, signature).map(|()| "ok".to_string())
        }
        _ => return Err(format!("unknown operation or wrong argument count: {op}")),
    };
    Ok(result.unwrap_or_else(|e| format!("error {}", e.name())))
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if !argv.is_empty() {
        let words: Vec<&str> = argv.iter().map(String::as_str).collect();
        let code = match run(&words) {
            Ok(line) => {
                println!("{line}");
                i32::from(line.starts_with("error "))
            }
            Err(reason) => {
                println!("usage {reason}");
                2
            }
        };
        std::process::exit(code);
    }
    let stdin = io::stdin();
    let mut out = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("read stdin");
        let words: Vec<&str> = line.split_whitespace().collect();
        let answer = run(&words).unwrap_or_else(|reason| format!("usage {reason}"));
        writeln!(out, "{answer}").expect("write stdout");
        out.flush().expect("flush stdout");
    }
}
