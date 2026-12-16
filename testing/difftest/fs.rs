//! The copy-on-write filesystem against `specs/Chimera/Fs.lean`.
//!
//! The spec says what a guest sees: the host's files, and from then on what
//! an ordinary filesystem would show of its operations, with the host as it
//! was unless the run is `--unsafe`. The code gets there another way, with an
//! upper layer of real files over the host, whiteouts and opaque directories.
//! A case runs the same operations on both and compares whether each was
//! done, what the guest sees at the end, and what the host holds at the end.
//!
//! A case is a host, whether the run is unsafe, and a sequence of operations.
//! The host is a small tree of real files in a temporary directory. A branch
//! is an `OverlayFs` over it, and an unsafe run is the `HostFs` itself, which
//! is what `chimera run --unsafe` mounts. Names are few, so that operations
//! meet: files are created where others were removed, and written below what
//! was created.
//!
//! The filesystem is reached as a guest reaches it, through a `Namespace`
//! that resolves each path first: the overlay relies on it, and creates
//! whatever directories lead to a path it is handed. Two things the namespace
//! does are left out of the spec, so no case has them: the root is never
//! named, and neither is a path that leads through a symlink, which the
//! namespace would follow.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use chimera_fs::{Errno, FileType, HostFs, Mode, MountFlags, Namespace, OpenFlags, OverlayFs};

use crate::{
    Args, Result,
    spec::{Rng, compare},
};

const CASES: u64 = 3_000;

/// Cases the oracle is asked at a time.
const BATCH: u64 = 1_000;

const NAMES: &[&str] = &["a", "b", "c"];
const TEXTS: &[&str] = &["x", "hello", "data1", ""];
const TARGETS: &[&str] = &["a", "../b", "/etc/passwd", "/a/b", "."];

#[derive(Clone)]
enum Node {
    File(String),
    Dir,
    Link(String),
}

enum Op {
    Create(String, Node),
    Write(String, String),
    Remove(String),
}

/// Runs the cases and says whether the code and the spec agreed on all.
pub fn run(args: &Args) -> Result<bool> {
    let cases = args.cases.unwrap_or(CASES);
    let end = args.seed.wrapping_add(cases);
    let mut seed = args.seed;
    while seed != end {
        let batch = BATCH.min(end.wrapping_sub(seed));
        let answered = (0..batch)
            .map(|i| case(seed.wrapping_add(i)))
            .collect::<Result<Vec<_>>>()?;
        if !compare(&answered)? {
            return Ok(false);
        }
        seed = seed.wrapping_add(batch);
    }
    println!("difftest: fs: {cases} cases agree");
    Ok(true)
}

/// The case of `seed`: the question, and the code's answer to it.
fn case(seed: u64) -> Result<(u64, String, String)> {
    let mut rng = Rng::seeded(seed);
    let scratch = Scratch::new(seed)?;
    let host = host(&mut rng);
    for (path, node) in &host {
        plant(&scratch.host(path), node)?;
    }
    let is_unsafe = rng.one_in(4);
    let fs = mount(&scratch, is_unsafe)?;

    // Paths a file was put at, which most operations are aimed at: one at a
    // path made up seldom finds a file there.
    let mut made: Vec<String> = host.keys().cloned().collect();
    let mut ops = Vec::new();
    let mut answers = Vec::new();
    for _ in 0..rng.below(14) {
        let op = op(&mut rng, &made);
        if let Op::Create(path, _) = &op {
            made.push(path.clone());
        }
        if through_link(&fs, op.path()) {
            continue;
        }
        let done = perform(&fs, &op);
        if std::env::var_os("DIFFTEST_DEBUG").is_some() {
            eprintln!("{} -> {done:?}", op.written());
        }
        answers.push(if done.is_ok() { "ok" } else { "no" });
        ops.push(op.written());
    }

    let mut seen = vec!["d:/".to_string()];
    walk(&mut Seen(&fs), "", &mut seen)?;
    seen.sort();
    let mut kept = vec!["d:/".to_string()];
    walk(&mut Kept(scratch.host("")), "", &mut kept)?;
    kept.sort();

    let files: Vec<String> = host.iter().map(|(p, n)| n.written(p)).collect();
    let question = format!(
        "run unsafe={} host={} ops={}",
        is_unsafe as u8,
        files.join(","),
        ops.join(",")
    );
    let answer = format!(
        "{} ; {} ; {}",
        answers.join(" "),
        seen.join(","),
        kept.join(",")
    );
    Ok((seed, question, answer))
}

/// A host: a few files, each in a directory that is there.
fn host(rng: &mut Rng) -> BTreeMap<String, Node> {
    let mut host = BTreeMap::new();
    for _ in 0..rng.below(10) {
        let path = rng.path(NAMES, 3);
        let parent = &path[..path.rfind('/').unwrap_or(0)];
        let in_dir = parent.is_empty() || matches!(host.get(parent), Some(Node::Dir));
        if in_dir && !host.contains_key(&path) {
            let node = node(rng);
            host.insert(path, node);
        }
    }
    host
}

fn node(rng: &mut Rng) -> Node {
    match rng.below(6) {
        0..2 => Node::Dir,
        2..5 => Node::File(rng.pick(TEXTS).to_string()),
        _ => Node::Link(rng.pick(TARGETS).to_string()),
    }
}

/// An operation, at a path of `made` three times in four when it is not a
/// creation.
fn op(rng: &mut Rng, made: &[String]) -> Op {
    let path = rng.path(NAMES, 3);
    if rng.below(10) < 4 {
        return Op::Create(path, node(rng));
    }
    let path = if made.is_empty() || rng.one_in(4) {
        path
    } else {
        rng.pick(made).clone()
    };
    if rng.one_in(3) {
        Op::Write(path, rng.pick(TEXTS).to_string())
    } else {
        Op::Remove(path)
    }
}

impl Node {
    fn written(&self, path: &str) -> String {
        match self {
            Node::Dir => format!("d:{path}"),
            Node::File(text) => format!("f:{path}:{text}"),
            Node::Link(target) => format!("l:{path}:{target}"),
        }
    }
}

impl Op {
    fn path(&self) -> &str {
        match self {
            Op::Create(path, _) | Op::Write(path, _) | Op::Remove(path) => path,
        }
    }

    fn written(&self) -> String {
        match self {
            Op::Create(path, node) => format!("create:{}", node.written(path)),
            Op::Write(path, text) => format!("write:{path}:{text}"),
            Op::Remove(path) => format!("remove:{path}"),
        }
    }
}

/// The namespace of a run on the scratch host, with a branch of the host at
/// its root, or the host itself.
fn mount(scratch: &Scratch, is_unsafe: bool) -> Result<Namespace> {
    let host = Arc::new(HostFs::new(scratch.host("")).map_err(errno)?);
    if is_unsafe {
        return Ok(Namespace::with_root(host, MountFlags::NONE));
    }
    match OverlayFs::new(host, scratch.0.join("delta")) {
        Ok(fs) => Ok(Namespace::with_root(Arc::new(fs), MountFlags::NONE)),
        Err(Errno(libc::ENOTSUP)) => Err(format!(
            "{} has no user xattrs, which a delta needs: set TMPDIR to a filesystem that has",
            scratch.0.display()
        )
        .into()),
        Err(e) => Err(errno(e)),
    }
}

/// Whether `path` leads through a symlink the guest sees.
fn through_link(fs: &Namespace, path: &str) -> bool {
    path.match_indices('/').skip(1).any(|(at, _)| {
        fs.stat_path(Path::new(&path[..at]), false)
            .is_ok_and(|stat| stat.file_type == FileType::Symlink)
    })
}

/// Does `op` as a guest would, with the calls a guest has.
fn perform(fs: &Namespace, op: &Op) -> std::result::Result<(), Errno> {
    let at = fs.resolve(Path::new(op.path()), false)?;
    let fill = |flags: i32, text: &str| {
        // openat2(2), which serves the open, refuses a mode without O_CREAT.
        let mode = if flags & libc::O_CREAT != 0 { 0o644 } else { 0 };
        let file = at.fs.open(&at.rel, OpenFlags(flags), Mode(mode))?;
        file.pwrite(text.as_bytes(), 0).map(|_| ())
    };
    match op {
        Op::Create(_, Node::Dir) => at.fs.mkdir(&at.rel, Mode(0o755)),
        Op::Create(_, Node::File(text)) => fill(
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            text,
        ),
        Op::Create(_, Node::Link(target)) => at.fs.symlink(Path::new(target), &at.rel),
        Op::Write(_, text) => fill(libc::O_WRONLY | libc::O_TRUNC | libc::O_NOFOLLOW, text),
        Op::Remove(_) => match at.fs.stat(&at.rel, false)?.file_type {
            FileType::Directory => at.fs.rmdir(&at.rel),
            _ => at.fs.unlink(&at.rel),
        },
    }
}

/// A tree that can be read a file at a time.
trait Tree {
    /// The names in the directory at `path`.
    fn names(&mut self, path: &str) -> Result<Vec<String>>;
    /// The file at `path`.
    fn node(&mut self, path: &str) -> Result<Node>;
}

/// Lists every file below `dir`, as the oracle writes them.
fn walk(tree: &mut dyn Tree, dir: &str, out: &mut Vec<String>) -> Result<()> {
    for name in tree.names(dir)? {
        let path = format!("{dir}/{name}");
        let node = tree.node(&path)?;
        out.push(node.written(&path));
        if matches!(node, Node::Dir) {
            walk(tree, &path, out)?;
        }
    }
    Ok(())
}

/// What a guest sees, read through the namespace.
struct Seen<'a>(&'a Namespace);

impl Tree for Seen<'_> {
    fn names(&mut self, path: &str) -> Result<Vec<String>> {
        let path = if path.is_empty() { "/" } else { path };
        let at = self.0.resolve(Path::new(path), false).map_err(errno)?;
        let flags = OpenFlags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW);
        let dir = at.fs.open(&at.rel, flags, Mode(0)).map_err(errno)?;
        Ok(dir
            .getdents()
            .map_err(errno)?
            .into_iter()
            .map(|entry| entry.name.to_string_lossy().into_owned())
            .filter(|name| name != "." && name != "..")
            .collect())
    }

    fn node(&mut self, path: &str) -> Result<Node> {
        let at = self.0.resolve(Path::new(path), false).map_err(errno)?;
        Ok(match at.fs.stat(&at.rel, false).map_err(errno)?.file_type {
            FileType::Directory => Node::Dir,
            FileType::Symlink => {
                let target = at.fs.readlink(&at.rel).map_err(errno)?;
                Node::Link(target.to_string_lossy().into_owned())
            }
            FileType::Regular => {
                let flags = OpenFlags(libc::O_RDONLY | libc::O_NOFOLLOW);
                let file = at.fs.open(&at.rel, flags, Mode(0)).map_err(errno)?;
                let mut text = vec![0; 64];
                let read = file.pread(&mut text, 0).map_err(errno)?;
                text.truncate(read);
                Node::File(String::from_utf8(text)?)
            }
            other => return Err(format!("{path} is a {other:?}").into()),
        })
    }
}

/// What the host holds, read from the scratch directory.
struct Kept(PathBuf);

impl Tree for Kept {
    fn names(&mut self, path: &str) -> Result<Vec<String>> {
        std::fs::read_dir(self.0.join(path.trim_start_matches('/')))?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect()
    }

    fn node(&mut self, path: &str) -> Result<Node> {
        let at = self.0.join(path.trim_start_matches('/'));
        let kind = std::fs::symlink_metadata(&at)?.file_type();
        Ok(if kind.is_dir() {
            Node::Dir
        } else if kind.is_symlink() {
            Node::Link(std::fs::read_link(&at)?.to_string_lossy().into_owned())
        } else {
            Node::File(std::fs::read_to_string(&at)?)
        })
    }
}

/// Makes the file `node` at `at`, on the real filesystem.
fn plant(at: &Path, node: &Node) -> Result<()> {
    match node {
        Node::Dir => std::fs::create_dir(at)?,
        Node::File(text) => std::fs::write(at, text)?,
        Node::Link(target) => std::os::unix::fs::symlink(target, at)?,
    }
    Ok(())
}

fn errno(e: Errno) -> Box<dyn std::error::Error> {
    std::io::Error::from_raw_os_error(e.0).into()
}

/// The directory of a case, with its host and its delta, removed with it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(seed: u64) -> Result<Scratch> {
        let name = format!("chimera-difftest-{}-{seed}", std::process::id());
        let scratch = Scratch(std::env::temp_dir().join(name));
        std::fs::create_dir_all(scratch.host(""))?;
        Ok(scratch)
    }

    /// Where the host's `path` is.
    fn host(&self, path: &str) -> PathBuf {
        self.0.join("host").join(path.trim_start_matches('/'))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
