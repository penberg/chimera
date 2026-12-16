//! The specs' oracle, which says what the specs make of each case, and the
//! generator the cases are made with.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
};

use crate::Result;

/// What the oracle of the specs answers to `input`, a case a line, an answer
/// a line.
pub fn ask(input: &str) -> Result<String> {
    let specs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs");
    let mut child = Command::new(lake()?)
        .args(["exe", "chimera-oracle"])
        .current_dir(specs)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // The oracle answers as it reads, so it is fed from another thread while
    // its answers are read here, or both pipes could fill.
    let mut stdin = child
        .stdin
        .take()
        .ok_or("the oracle's input is not piped")?;
    let input = input.to_string();
    let feeder = thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output()?;
    let fed = feeder.join().map_err(|_| "the oracle's feeder panicked")?;
    // An oracle that fails, as when a spec does not compile, stops reading,
    // and the feeder's broken pipe would hide why it failed.
    if !output.status.success() {
        return Err(format!(
            "the oracle failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    fed?;
    Ok(String::from_utf8(output.stdout)?)
}

/// Where `lake` is: on the path, or where elan installs it.
fn lake() -> Result<PathBuf> {
    let elan = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".elan/bin/lake"));
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .map(|dir| dir.join("lake"))
        .chain(elan)
        .find(|path| path.is_file())
        .ok_or_else(|| "no lake: install a Lean toolchain with elan".into())
}

/// Compares what the code answers to each question with what the specs
/// answer, and says whether they agree on all. `cases` are the questions,
/// each with the code's answer and the seed it was made from.
pub fn compare(cases: &[(u64, String, String)]) -> Result<bool> {
    let input: String = cases
        .iter()
        .map(|(_, question, _)| format!("{question}\n"))
        .collect();
    let spec = ask(&input)?;
    let mut answers = spec.lines();
    for (seed, question, code) in cases {
        let spec = answers
            .next()
            .ok_or("the oracle left a question unanswered")?;
        if code != spec {
            eprintln!("difftest: the case of seed {seed} disagrees");
            eprintln!("  case: {question}\n  code: {code}\n  spec: {spec}");
            eprintln!("  again: make difftest DIFFTEST_ARGS=\"--seed {seed} --cases 1\"");
            return Ok(false);
        }
    }
    Ok(true)
}

/// A xorshift generator, so that a case is the same on every run.
pub struct Rng(u64);

impl Rng {
    /// A generator for the case made from `seed`.
    pub fn seeded(seed: u64) -> Rng {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        for _ in 0..4 {
            rng.below(1);
        }
        rng
    }

    /// A number below `n`, or 0 if `n` is.
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }

    /// One time in `n`.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    /// One of `items`.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// A path of one to `depth` of `names`, written with slashes.
    pub fn path(&mut self, names: &[&str], depth: usize) -> String {
        (0..=self.below(depth))
            .map(|_| format!("/{}", self.pick(names)))
            .collect()
    }
}
