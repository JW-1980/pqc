//! Writes `vectors/pqc-v2.json`: `cargo run -p pqc --example gen-vectors`.
//!
//! Deterministic cases are recomputed from fixed seeds. Hedged signatures already in the
//! file are kept when their inputs are unchanged and they still verify, so re-running
//! the generator does not change the file.

#[path = "../tests/support/hpke_oracle.rs"]
mod hpke_oracle;
#[path = "../tests/support/vectors_gen.rs"]
mod vectors_gen;

fn main() {
    let path = vectors_gen::path();
    let existing = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
    let value = vectors_gen::build(existing.as_ref());
    std::fs::write(&path, vectors_gen::render(&value)).expect("write vectors");
    let cases = value["cases"].as_array().map_or(0, Vec::len);
    println!("wrote {} ({cases} cases)", path.display());
}
