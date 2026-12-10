//! Chimera's filesystem: the [`Vfs`] traits a filesystem implements, the
//! [`Namespace`] that resolves a path to the filesystem serving it, the
//! passthrough [`HostFs`], the copy-on-write [`OverlayFs`] together with the
//! on-disk delta format it writes, and the [`View`] that shows only part of
//! a filesystem.
//!
//! Nothing here knows how a program reaches the filesystem. A front end turns
//! its requests into `Vfs` calls: the interposition sandbox's `Personality`
//! for a guest's system calls, and the [`fuse`] bridge, on Linux, for the
//! kernel's FUSE requests. What differs per host — how a directory is confined, how an
//! xattr is spelled, how an atomic rename is requested — lives behind two
//! seams under `sys/`: `hostfs`, the passthrough filesystem, and `fsops`, the
//! handful of primitives the delta format needs.

mod delta;
#[cfg(target_os = "linux")]
pub mod fuse;
mod namespace;
mod overlayfs;
mod sys;
mod vfs;
mod view;

pub use namespace::{MountFlags, Namespace, Resolved, normalize};
pub use overlayfs::OverlayFs;
pub use sys::{
    fsops::ENOATTR,
    hostfs::{BACKING_FLOOR, HostFs},
};
pub use vfs::{
    DirEntry, Errno, File, FileType, Mode, OpenFlags, RenameFlags, Stat, StatFs, Timespec, Vfs,
    WriteResult,
};
pub use view::View;

// The tooling side of the delta format, for inspecting and applying a delta
// from outside a sandbox: the marker predicates, the origin record a copy-up
// leaves behind, the applied-state writers `fs apply` advances after each
// successful host operation, and the extended-attribute copy that replays a
// change's attributes onto the host in the host's own xattr spelling.
pub use delta::{
    Origin, XATTR_NAMESPACE, copy_path_xattrs, is_applied, is_opaque, is_whiteout, mark_applied,
    origin, record_origin, replayable_xattr,
};
