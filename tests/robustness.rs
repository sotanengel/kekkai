//! Deterministic mutation testing of the whole validate pipeline.
//!
//! Mutated copies of the fixtures go through reading, parsing, decoding, the
//! rules, and both renderers. Every input must end in a report, never a
//! panic, and a structurally broken input must never pass.
//!
//! The generator is a fixed-seed xorshift, so a failure reproduces on every
//! run and machine. A failing input is printed so that it can be kept as a
//! regression case below.

// Test code may abort on setup failures; the deny lints in Cargo.toml target
// the shipped binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Only the fixtures are used here, not the temp-dir helpers.
#[allow(dead_code)]
mod common;

use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::Instant;

use kekkai::commands::validate::{Outcome, validate_bytes};
use kekkai::exit_code::Exit;
use kekkai::output::{Color, Options, Verbosity, human, json};

use common::{BROKEN, MINIMAL, SAFE};

/// Mutated inputs per fixture.
const CASES_PER_FIXTURE: usize = 3_000;

/// Mutated inputs per small seed.
const CASES_PER_SMALL_SEED: usize = 800;

/// Small documents that reach parser paths the fixtures do not use.
const SMALL_SEEDS: &[&str] = &[
    "a: [b, {c: d}, \"e\\n\\u00e9\", 'f''g']\n",
    "? complex\n: value\n? [x, y]\n: z\n",
    "k: |\n  block\n  text\nj: >-\n  folded\n  text\nl: |2+\n   kept\n\n",
    "%YAML 1.2\n%TAG !e! tag:example.com,2000:\n--- !e!x &a\nk: *a\n...\n--- second\n",
    "tools:\n  - {name: x, source: mcp, command: [a, \"b c\"], credentials: [k]}\ncredentials: [{name: k, source: env, env: K, scope: s}]\n",
    "\"quoted key\": 1\n'single': 2\nplain: \"multi\n  line\"\n",
    "- - - [ [ { a: [ {b: c} ] } ] ]\n- ? a\n  : b\n",
    "a:\n\t- tab\nb:   \n  -\n  - ~\n",
];

/// Fragments that change YAML structure when inserted anywhere.
const YAML_FRAGMENTS: &[&str] = &[
    ":",
    ": ",
    "- ",
    "-",
    "[",
    "]",
    "{",
    "}",
    ",",
    "#",
    "&a ",
    "*a",
    "&",
    "*",
    "!",
    "!!str ",
    "!!binary ",
    "!<tag:x> ",
    "!e!",
    "|",
    "|-",
    "|+",
    ">",
    ">2",
    "'",
    "\"",
    "\"\\",
    "\\u",
    "\\x",
    "%YAML 1.2\n",
    "%TAG ! tag:x,2000:\n",
    "%",
    "---\n",
    "--- ",
    "...\n",
    "? ",
    "?",
    "\t",
    "\n",
    "\r\n",
    "\r",
    "  ",
    "    ",
    "@",
    "`",
    "\u{feff}",
    "\u{0}",
    "\u{85}",
    "\u{2028}",
    "${env:X}",
    "${",
    "~",
    "null",
    "<<: ",
    "0x",
    "1e999",
    ".inf",
    "-.nan",
    "9223372036854775808",
];

/// A small xorshift64* generator; deterministic across platforms.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value in `0..bound`; `bound` must be positive.
    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// Applies one random mutation to `bytes`.
fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let len = bytes.len();
    let at = |rng: &mut Rng| rng.below(len + 1);
    match rng.below(9) {
        0 if len > 0 => {
            let i = rng.below(len);
            bytes[i] = u8::try_from(rng.below(256)).unwrap();
        }
        1 => {
            let i = at(rng);
            bytes.insert(i, u8::try_from(rng.below(256)).unwrap());
        }
        2 if len > 0 => {
            let start = rng.below(len);
            let end = (start + 1 + rng.below(8)).min(len);
            bytes.drain(start..end);
        }
        3 => bytes.truncate(at(rng)),
        4 | 5 => {
            let fragment = YAML_FRAGMENTS[rng.below(YAML_FRAGMENTS.len())];
            let i = at(rng);
            bytes.splice(i..i, fragment.bytes());
        }
        6 if len > 0 => {
            let start = rng.below(len);
            let end = (start + 1 + rng.below(64)).min(len);
            let slice = bytes[start..end].to_vec();
            let i = at(rng);
            bytes.splice(i..i, slice);
        }
        7 => {
            // Shift the indentation of one line, which moves keys between mappings.
            let starts: Vec<usize> = std::iter::once(0)
                .chain(
                    bytes
                        .iter()
                        .enumerate()
                        .filter(|(_, b)| **b == b'\n')
                        .map(|(i, _)| i + 1),
                )
                .filter(|i| *i <= len)
                .collect();
            let line = starts[rng.below(starts.len())];
            if rng.below(2) == 0 {
                bytes.splice(line..line, *b"  ");
            } else if bytes.get(line) == Some(&b' ') {
                bytes.remove(line);
            }
        }
        _ => {
            // Swap two lines.
            let text = String::from_utf8_lossy(bytes).into_owned();
            let mut lines: Vec<&str> = text.split('\n').collect();
            let (a, b) = (rng.below(lines.len()), rng.below(lines.len()));
            lines.swap(a, b);
            *bytes = lines.join("\n").into_bytes();
        }
    }
}

/// Runs the pipeline on `bytes` and checks the invariants that hold for
/// every input. Returns a description of the first broken invariant.
fn check(bytes: &[u8]) -> Result<(), String> {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let report = validate_bytes(PathBuf::from("harness.yaml"), bytes);
        let exit = report.exit();
        let invalid = matches!(report.outcome, Outcome::Invalid(_));
        let mut documents = Vec::new();
        for verbosity in [Verbosity::Normal, Verbosity::Verbose, Verbosity::Quiet] {
            let options = Options {
                verbosity,
                color: Color {
                    stdout: true,
                    stderr: true,
                },
            };
            let _ = human::validate(&report, options);
            documents.push(json::validate(&report, options).stdout);
        }
        (exit, invalid, documents)
    }));
    let (exit, invalid, documents) = outcome.map_err(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(ToString::to_string)
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        format!("panicked: {message}")
    })?;
    if invalid && exit != Exit::Usage {
        return Err(format!("a structural violation exited with {exit:?}"));
    }
    for document in documents.iter().filter(|document| !document.is_empty()) {
        serde_json::from_str::<serde_json::Value>(document)
            .map_err(|err| format!("JSON output does not parse ({err}): {document}"))?;
    }
    Ok(())
}

#[test]
fn mutated_manifests_never_panic() {
    let started = Instant::now();
    let seeds = [SAFE, BROKEN, MINIMAL]
        .into_iter()
        .map(|seed| (seed, CASES_PER_FIXTURE))
        .chain(SMALL_SEEDS.iter().map(|seed| (*seed, CASES_PER_SMALL_SEED)));
    let mut rng = Rng(0x6b65_6b6b_6169_2026);
    let mut failures = Vec::new();
    let mut total = 0;
    for (seed, cases) in seeds {
        for _ in 0..cases {
            let mut bytes = seed.as_bytes().to_vec();
            for _ in 0..=rng.below(4) {
                mutate(&mut rng, &mut bytes);
            }
            total += 1;
            if let Err(why) = check(&bytes) {
                failures.push(format!(
                    "{why}\n  input: {:?}",
                    String::from_utf8_lossy(&bytes)
                ));
                if failures.len() >= 5 {
                    break;
                }
            }
        }
    }
    eprintln!("{total} mutated inputs in {:?}", started.elapsed());
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
fn hostile_inputs_never_panic() {
    let deep_flow = |open: &str| open.repeat(100_000);
    let mut deep_block = String::new();
    for depth in 0..2_000 {
        deep_block.push_str(&" ".repeat(depth));
        deep_block.push_str("- \n");
    }
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"\xef\xbb\xbf".to_vec(),
        b"\0".to_vec(),
        b"\xff\xfe".to_vec(),
        deep_flow("[").into_bytes(),
        deep_flow("{").into_bytes(),
        deep_flow("{a: ").into_bytes(),
        deep_flow("- ").into_bytes(),
        deep_flow("? ").into_bytes(),
        deep_flow("&a ").into_bytes(),
        deep_flow("!t ").into_bytes(),
        deep_block.into_bytes(),
        format!("a: \"{}\"\n", "\\".repeat(10_001)).into_bytes(),
        format!("a: {}\n", "x".repeat(900_000)).into_bytes(),
        "---\n".repeat(10_000).into_bytes(),
        "%YAML 1.2\n".repeat(1_000).into_bytes(),
        "a: |\n".repeat(1_000).into_bytes(),
        "\t\n \t\r\n".repeat(1_000).into_bytes(),
        "a:\n".repeat(10_000).into_bytes(),
        format!("{}\n", "key: value, ".repeat(10_000)).into_bytes(),
    ];
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|bytes| {
            check(bytes).err().map(|why| {
                let shown: String = String::from_utf8_lossy(bytes).chars().take(80).collect();
                format!("{why}\n  input starts: {shown:?}")
            })
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
