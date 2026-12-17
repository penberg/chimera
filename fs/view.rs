//! A [`View`] onto another filesystem that shows only part of it.
//!
//! A view knows three lists of absolute paths. A *hidden* path, and
//! everything below it, does not exist and cannot be created. A *closed*
//! directory stays visible itself, but nothing below it does, except the
//! *open* paths and the directories that lead to them, which list only the
//! entries on the way. Hidden wins over open: a hidden path inside an open
//! directory stays hidden.
//!
//! A view decides by the path it is asked about and nothing else, so the
//! paths it is given must be the real ones, with no symlink on the way, and
//! it never lets a caller skip the walk that resolves a symlink to the path
//! it names: [`Vfs::confines`] is false and [`Vfs::stat_fast`] declines.
//!
//! Under a copy-on-write [`OverlayFs`] a view filters the lower layer only,
//! so a closed directory is empty but new files can be created in it. Over
//! the overlay, a view of the hidden paths alone also hides what the upper
//! layer holds at them.
//!
//! [`OverlayFs`]: crate::OverlayFs

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::vfs::{
    DirEntry, Errno, File, Mode, OpenFlags, RenameFlags, Stat, StatFs, Timespec, Vfs, WriteResult,
};

pub struct View {
    inner: Arc<dyn Vfs>,
    rules: Arc<Rules>,
}

impl View {
    /// Show `inner` without the `hidden` paths and with the `closed`
    /// directories closed except for the `open` paths.
    pub fn new(
        inner: Arc<dyn Vfs>,
        mut hidden: Vec<PathBuf>,
        closed: Vec<PathBuf>,
        open: Vec<PathBuf>,
    ) -> Self {
        hidden.sort();
        // A path sorts right before everything below it.
        hidden.dedup_by(|path, above| path.starts_with(above));
        View {
            inner,
            rules: Arc::new(Rules {
                hidden,
                closed,
                open,
            }),
        }
    }

    fn masked(&self, path: &Path) -> bool {
        self.rules.masked(path)
    }

    /// For an operation on an existing path.
    fn existing(&self, path: &Path) -> Result<(), Errno> {
        if self.masked(path) {
            return Err(Errno::ENOENT);
        }
        Ok(())
    }

    /// For an operation that creates a name, which fails if the name is
    /// taken and so cannot take anything away: the name must be in sight.
    fn creating(&self, path: &Path) -> Result<(), Errno> {
        if self.masked(path) {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    /// For an operation that removes or renames a name, or renames onto
    /// one. A name that is out of sight cannot be taken, and nor can a
    /// directory that holds a hidden path, since what it brings or takes
    /// away is not checked name by name.
    fn naming(&self, path: &Path) -> Result<(), Errno> {
        if self.masked(path) || self.rules.hidden.iter().any(|h| h.starts_with(path)) {
            return Err(Errno::EACCES);
        }
        Ok(())
    }
}

impl Vfs for View {
    fn open(&self, path: &Path, flags: OpenFlags, mode: Mode) -> Result<Box<dyn File>, Errno> {
        if self.masked(path) {
            return Err(if flags.create() {
                Errno::EACCES
            } else {
                Errno::ENOENT
            });
        }
        let file = self.inner.open(path, flags, mode)?;
        Ok(Box::new(ViewFile {
            inner: file,
            path: path.to_path_buf(),
            rules: Arc::clone(&self.rules),
        }))
    }

    fn stat(&self, path: &Path, follow: bool) -> Result<Stat, Errno> {
        self.existing(path)?;
        self.inner.stat(path, follow)
    }

    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        self.existing(path)?;
        self.inner.readlink(path)
    }

    fn mkdir(&self, path: &Path, mode: Mode) -> Result<(), Errno> {
        self.creating(path)?;
        self.inner.mkdir(path, mode)
    }

    fn unlink(&self, path: &Path) -> Result<(), Errno> {
        self.existing(path)?;
        self.inner.unlink(path)
    }

    fn rmdir(&self, path: &Path) -> Result<(), Errno> {
        self.existing(path)?;
        self.naming(path)?;
        self.inner.rmdir(path)
    }

    fn symlink(&self, target: &Path, link: &Path) -> Result<(), Errno> {
        self.creating(link)?;
        self.inner.symlink(target, link)
    }

    fn link(&self, old: &Path, new: &Path) -> Result<(), Errno> {
        self.existing(old)?;
        self.creating(new)?;
        self.inner.link(old, new)
    }

    fn rename(&self, from: &Path, to: &Path, flags: RenameFlags) -> Result<(), Errno> {
        self.existing(from)?;
        self.naming(from)?;
        self.naming(to)?;
        self.inner.rename(from, to, flags)
    }

    fn chmod(&self, path: &Path, follow: bool, mode: Mode) -> Result<(), Errno> {
        self.existing(path)?;
        self.inner.chmod(path, follow, mode)
    }

    fn chown(&self, path: &Path, follow: bool, uid: u32, gid: u32) -> Result<(), Errno> {
        self.existing(path)?;
        self.inner.chown(path, follow, uid, gid)
    }

    fn utimens(
        &self,
        path: &Path,
        follow: bool,
        times: Option<[Timespec; 2]>,
    ) -> Result<(), Errno> {
        self.existing(path)?;
        self.inner.utimens(path, follow, times)
    }

    fn mknod(&self, path: &Path, mode: Mode, dev: u64) -> Result<(), Errno> {
        self.creating(path)?;
        self.inner.mknod(path, mode, dev)
    }

    fn setxattr(
        &self,
        path: &Path,
        follow: bool,
        name: &OsStr,
        value: &[u8],
        flags: i32,
    ) -> Result<(), Errno> {
        self.existing(path)?;
        self.inner.setxattr(path, follow, name, value, flags)
    }

    fn removexattr(&self, path: &Path, follow: bool, name: &OsStr) -> Result<(), Errno> {
        self.existing(path)?;
        self.inner.removexattr(path, follow, name)
    }

    fn statfs(&self, path: &Path) -> Result<StatFs, Errno> {
        self.existing(path)?;
        self.inner.statfs(path)
    }

    fn bind(
        &self,
        path: &Path,
        bind: &mut dyn FnMut(&Path) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        self.creating(path)?;
        self.inner.bind(path, bind)
    }

    fn resolve_fast(&self, path: &Path) -> Option<Stat> {
        // A proof that no symlink takes part makes the path the object, so
        // the path decides as it does for every other call.
        if self.masked(path) {
            return None;
        }
        self.inner.resolve_fast(path)
    }

    fn stat_fast(&self, _path: &Path, _follow: bool) -> Option<Result<Stat, Errno>> {
        None
    }

    fn materialize(&self, path: &Path) -> Result<PathBuf, Errno> {
        self.existing(path)?;
        self.inner.materialize(path)
    }

    fn host_path(&self, path: &Path) -> Option<PathBuf> {
        if self.masked(path) {
            return None;
        }
        self.inner.host_path(path)
    }

    fn confines(&self) -> bool {
        false
    }
}

/// The lists a [`View`] decides by, shared with each file it opens.
struct Rules {
    /// Sorted, and none below another, so that the only one a path can lie
    /// under is the last that does not sort after it.
    hidden: Vec<PathBuf>,
    closed: Vec<PathBuf>,
    open: Vec<PathBuf>,
}

impl Rules {
    /// Whether the path is out of sight: hidden, or closed and not on the
    /// way to an open path.
    fn masked(&self, path: &Path) -> bool {
        let after = self.hidden.partition_point(|h| h.as_path() <= path);
        let hidden = after > 0 && path.starts_with(&self.hidden[after - 1]);
        let closed = self.closed.iter().any(|c| path != c && path.starts_with(c))
            && !self
                .open
                .iter()
                .any(|o| path.starts_with(o) || o.starts_with(path));
        hidden || closed
    }
}

/// A file opened through a [`View`]: a directory lists only what the view
/// shows.
struct ViewFile {
    inner: Box<dyn File>,
    path: PathBuf,
    rules: Arc<Rules>,
}

impl File for ViewFile {
    fn pread(&self, buf: &mut [u8], offset: u64) -> Result<usize, Errno> {
        self.inner.pread(buf, offset)
    }

    fn pwrite(&self, buf: &[u8], offset: u64) -> Result<usize, Errno> {
        self.inner.pwrite(buf, offset)
    }

    fn append(&self, buf: &[u8]) -> Result<WriteResult, Errno> {
        self.inner.append(buf)
    }

    fn fstat(&self) -> Result<Stat, Errno> {
        self.inner.fstat()
    }

    fn fstatfs(&self) -> Result<StatFs, Errno> {
        self.inner.fstatfs()
    }

    fn ftruncate(&self, len: u64) -> Result<(), Errno> {
        self.inner.ftruncate(len)
    }

    fn fsync(&self) -> Result<(), Errno> {
        self.inner.fsync()
    }

    fn fchmod(&self, mode: Mode) -> Result<(), Errno> {
        self.inner.fchmod(mode)
    }

    fn fchmodat_empty(&self, mode: Mode) -> Result<(), Errno> {
        self.inner.fchmodat_empty(mode)
    }

    fn fchown(&self, uid: u32, gid: u32) -> Result<(), Errno> {
        self.inner.fchown(uid, gid)
    }

    fn fchownat_empty(&self, uid: u32, gid: u32) -> Result<(), Errno> {
        self.inner.fchownat_empty(uid, gid)
    }

    fn futimens(&self, times: Option<[Timespec; 2]>) -> Result<(), Errno> {
        self.inner.futimens(times)
    }

    fn utimensat_empty(&self, times: Option<[Timespec; 2]>) -> Result<(), Errno> {
        self.inner.utimensat_empty(times)
    }

    fn fsetxattr(&self, name: &OsStr, value: &[u8], flags: i32) -> Result<(), Errno> {
        self.inner.fsetxattr(name, value, flags)
    }

    fn fremovexattr(&self, name: &OsStr) -> Result<(), Errno> {
        self.inner.fremovexattr(name)
    }

    fn fallocate(&self, mode: i32, offset: u64, len: u64) -> Result<(), Errno> {
        self.inner.fallocate(mode, offset, len)
    }

    fn getdents(&self) -> Result<Vec<DirEntry>, Errno> {
        let mut entries = self.inner.getdents()?;
        entries.retain(|e| {
            e.name == "." || e.name == ".." || !self.rules.masked(&self.path.join(&e.name))
        });
        Ok(entries)
    }

    fn host_fd(&self) -> Option<std::os::fd::RawFd> {
        self.inner.host_fd()
    }

    fn detach_reservation(&mut self) -> Option<std::os::fd::OwnedFd> {
        self.inner.detach_reservation()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::{HostFs, OverlayFs};

    struct Scratch {
        path: PathBuf,
    }

    impl Scratch {
        /// A tree with a closed home holding an open project, a secret
        /// directory and a secret file inside the project.
        fn new() -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("chimera-view-{}-{}", std::process::id(), n));
            for dir in [
                "lower/home/.ssh",
                "lower/home/other",
                "lower/home/project",
                "lower/etc",
            ] {
                std::fs::create_dir_all(path.join(dir)).unwrap();
            }
            for file in [
                "lower/home/.ssh/id",
                "lower/home/other/f",
                "lower/home/project/p",
                "lower/home/project/.env",
                "lower/etc/conf",
            ] {
                std::fs::write(path.join(file), "x").unwrap();
            }
            Self { path }
        }

        fn lower(&self) -> Arc<dyn Vfs> {
            Arc::new(HostFs::new(self.path.join("lower")).unwrap())
        }

        fn view(&self) -> View {
            view_of(self.lower())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn view_of(inner: Arc<dyn Vfs>) -> View {
        View::new(
            inner,
            vec!["/home/.ssh".into(), "/home/project/.env".into()],
            vec!["/home".into()],
            vec!["/home/project".into()],
        )
    }

    fn listing(fs: &dyn Vfs, path: &str) -> Vec<String> {
        let dir = fs
            .open(
                Path::new(path),
                OpenFlags(libc::O_RDONLY | libc::O_DIRECTORY),
                Mode(0),
            )
            .unwrap();
        let mut names: Vec<String> = dir
            .getdents()
            .unwrap()
            .into_iter()
            .map(|e| e.name.to_string_lossy().into_owned())
            .filter(|n| n != "." && n != "..")
            .collect();
        names.sort();
        names
    }

    fn errno<T>(r: Result<T, Errno>) -> Errno {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e,
        }
    }

    #[test]
    fn hidden_and_closed_paths_do_not_exist() {
        let s = Scratch::new();
        let v = s.view();
        for path in [
            "/home/.ssh",
            "/home/.ssh/id",
            "/home/other",
            "/home/other/f",
            "/home/project/.env",
        ] {
            assert_eq!(
                errno(v.stat(Path::new(path), false)),
                Errno::ENOENT,
                "{path}"
            );
            assert!(v.host_path(Path::new(path)).is_none(), "{path}");
        }
        for path in ["/home", "/home/project", "/home/project/p", "/etc/conf"] {
            assert!(v.stat(Path::new(path), false).is_ok(), "{path}");
        }
    }

    #[test]
    fn listings_show_only_what_the_view_shows() {
        let s = Scratch::new();
        let v = s.view();
        assert_eq!(listing(&v, "/home"), ["project"]);
        assert_eq!(listing(&v, "/home/project"), ["p"]);
        assert_eq!(listing(&v, "/etc"), ["conf"]);
    }

    #[test]
    fn directories_on_the_way_to_an_open_path_list_only_it() {
        let s = Scratch::new();
        std::fs::create_dir_all(s.path.join("lower/home/a/b")).unwrap();
        std::fs::write(s.path.join("lower/home/a/sibling"), "x").unwrap();
        let v = View::new(
            s.lower(),
            Vec::new(),
            vec!["/home".into()],
            vec!["/home/a/b".into()],
        );
        assert_eq!(listing(&v, "/home"), ["a"]);
        assert_eq!(listing(&v, "/home/a"), ["b"]);
        assert_eq!(
            errno(v.stat(Path::new("/home/a/sibling"), false)),
            Errno::ENOENT
        );
    }

    #[test]
    fn hidden_names_cannot_be_taken() {
        let s = Scratch::new();
        let v = s.view();
        assert_eq!(
            errno(v.mkdir(Path::new("/home/.ssh"), Mode(0o700))),
            Errno::EACCES
        );
        let create = OpenFlags(libc::O_CREAT | libc::O_WRONLY);
        assert_eq!(
            errno(v.open(Path::new("/home/project/.env"), create, Mode(0o600))),
            Errno::EACCES
        );
        let none = RenameFlags(0);
        // The project holds a hidden file, so it can be neither moved away
        // nor replaced; and nothing can move onto a hidden name.
        assert_eq!(
            errno(v.rename(Path::new("/home/project"), Path::new("/etc/x"), none)),
            Errno::EACCES
        );
        assert_eq!(
            errno(v.rename(Path::new("/etc/conf"), Path::new("/home/.ssh"), none)),
            Errno::EACCES
        );
        assert_eq!(
            errno(v.link(Path::new("/etc/conf"), Path::new("/home/project/.env"))),
            Errno::EACCES
        );
    }

    #[test]
    fn a_closed_directory_under_an_overlay_is_empty_but_writable() {
        let s = Scratch::new();
        let lower: Arc<dyn Vfs> = Arc::new(s.view());
        let overlay = match OverlayFs::new(lower, s.path.join("delta")) {
            Ok(fs) => fs,
            // The delta needs user xattrs, which a test host may not have.
            Err(Errno(libc::ENOTSUP)) => return,
            Err(e) => panic!("overlay open failed: {e:?}"),
        };
        // Over the change-set, only the hidden paths.
        let fs = View::new(
            Arc::new(overlay),
            vec![
                "/home/.ssh".into(),
                "/home/project/.env".into(),
                "/home/cfg/app/key".into(),
            ],
            Vec::new(),
            Vec::new(),
        );
        let create = OpenFlags(libc::O_CREAT | libc::O_WRONLY);
        fs.open(Path::new("/home/new"), create, Mode(0o644))
            .unwrap();
        // A directory of the host's name starts empty: its host contents
        // stay out of sight.
        fs.mkdir(Path::new("/home/other"), Mode(0o755)).unwrap();
        assert_eq!(listing(&fs, "/home"), ["new", "other", "project"]);
        assert!(listing(&fs, "/home/other").is_empty());
        assert_eq!(
            errno(fs.stat(Path::new("/home/other/f"), false)),
            Errno::ENOENT
        );
        assert_eq!(
            errno(fs.mkdir(Path::new("/home/.ssh"), Mode(0o700))),
            Errno::EACCES
        );
        // The directories that would hold a hidden path can be made: making
        // a name takes nothing away. The hidden path itself cannot.
        fs.mkdir(Path::new("/home/cfg"), Mode(0o755)).unwrap();
        fs.mkdir(Path::new("/home/cfg/app"), Mode(0o755)).unwrap();
        assert_eq!(
            errno(fs.open(Path::new("/home/cfg/app/key"), create, Mode(0o600))),
            Errno::EACCES
        );
        assert!(!s.path.join("lower/home/new").exists());
    }

    #[test]
    fn hidden_paths_are_found_among_their_neighbours() {
        let s = Scratch::new();
        let hidden = ["/h/b/c", "/h/b", "/h/a", "/h/b-x", "/h/b", "/h/d/e"];
        let v = View::new(
            s.lower(),
            hidden.map(PathBuf::from).to_vec(),
            Vec::new(),
            Vec::new(),
        );
        for path in [
            "/h/a", "/h/a/z", "/h/b", "/h/b/a", "/h/b/c/d", "/h/b/z", "/h/b-x/y", "/h/d/e/f",
        ] {
            assert!(v.masked(Path::new(path)), "{path}");
        }
        for path in [
            "/", "/h", "/h/a-x", "/h/b-", "/h/b.c", "/h/c", "/h/d", "/h/d/f", "/z",
        ] {
            assert!(!v.masked(Path::new(path)), "{path}");
        }
    }
}
