//! Command-line option parsing for the `chimera` program.

use argh::FromArgs;

/// Run a command in zero-setup sandbox.
#[derive(FromArgs)]
pub struct Opts {
    #[argh(subcommand)]
    pub command: Command,
}

/// Subcommands `chimera` understands.
#[derive(FromArgs)]
#[argh(subcommand)]
pub enum Command {
    Run(RunCmd),
    // A mount serves a filesystem's merged view over FUSE, which only the
    // Linux kernel offers.
    #[cfg(target_os = "linux")]
    Mount(MountCmd),
    Version(VersionCmd),
    Fs(FsCmd),
    Tool(ToolCmd),
    Identity(IdentityCmd),
}

/// Mount a filesystem's merged view — the live host with the filesystem's
/// changes applied — at a directory, through FUSE. Writes land in the
/// filesystem's change-set, exactly as a run resuming it would leave them.
/// Runs until unmounted (`fusermount -u`, `umount`, or Ctrl-C).
#[cfg(target_os = "linux")]
#[derive(FromArgs)]
#[argh(subcommand, name = "mount")]
pub struct MountCmd {
    /// mount read-only: the merged view is browsable but immutable
    #[argh(switch)]
    pub read_only: bool,

    /// let the kernel cache entries and attributes for this many seconds.
    /// The default 0 revalidates every operation against the live host;
    /// a nonzero value trades bounded staleness (changes made outside the
    /// mount may lag by up to this long) for far fewer FUSE round trips
    #[argh(option, default = "0")]
    pub cache: u64,

    /// filesystem id or path
    #[argh(positional)]
    pub filesystem: String,

    /// directory to mount at
    #[argh(positional)]
    pub mountpoint: String,
}

/// Manage filesystems: the change-sets kept runs leave behind.
#[derive(FromArgs)]
#[argh(subcommand, name = "fs")]
pub struct FsCmd {
    #[argh(subcommand)]
    pub action: FsAction,
}

/// `fs` subcommands.
#[derive(FromArgs)]
#[argh(subcommand)]
pub enum FsAction {
    List(FsListCmd),
    Diff(FsDiffCmd),
    Apply(FsApplyCmd),
    Branch(FsBranchCmd),
    Rm(FsRmCmd),
    Prune(FsPruneCmd),
}

/// List kept filesystems.
#[derive(FromArgs)]
#[argh(subcommand, name = "list")]
pub struct FsListCmd {}

/// Show what a filesystem changed, relative to the live host: A added,
/// M modified, D deleted.
#[derive(FromArgs)]
#[argh(subcommand, name = "diff")]
pub struct FsDiffCmd {
    /// filesystem id or path
    #[argh(positional)]
    pub filesystem: String,
}

/// Copy a filesystem's changes onto the host — the adopt step. A file whose
/// host copy changed since the filesystem copied it up is refused, not
/// clobbered.
#[derive(FromArgs)]
#[argh(subcommand, name = "apply")]
pub struct FsApplyCmd {
    /// filesystem id or path
    #[argh(positional)]
    pub filesystem: String,
}

/// Fork a filesystem: a new filesystem seeded with a copy of the source's
/// changes, leaving the source untouched. Prints the new filesystem's id.
#[derive(FromArgs)]
#[argh(subcommand, name = "branch")]
pub struct FsBranchCmd {
    /// source filesystem id or path
    #[argh(positional)]
    pub filesystem: String,
}

/// Remove filesystems.
#[derive(FromArgs)]
#[argh(subcommand, name = "rm")]
pub struct FsRmCmd {
    /// filesystem ids or paths
    #[argh(positional)]
    pub filesystems: Vec<String>,
}

/// Remove every filesystem no live session is using, after confirmation.
#[derive(FromArgs)]
#[argh(subcommand, name = "prune")]
pub struct FsPruneCmd {
    /// remove without asking for confirmation
    #[argh(switch, short = 'f')]
    pub force: bool,
}

/// Show the tools on this host that a run can be granted, and add others.
/// A tool is a program with its configuration and its secrets.
#[derive(FromArgs)]
#[argh(subcommand, name = "tool")]
pub struct ToolCmd {
    #[argh(subcommand)]
    pub action: ToolAction,
}

/// `tool` subcommands.
#[derive(FromArgs)]
#[argh(subcommand)]
pub enum ToolAction {
    List(ToolListCmd),
    Show(ToolShowCmd),
    Add(ToolAddCmd),
    Rm(ToolRmCmd),
}

/// List the tools found on this host and the ones added.
#[derive(FromArgs)]
#[argh(subcommand, name = "list")]
pub struct ToolListCmd {}

/// Show what a run granted a tool can run, use and read.
#[derive(FromArgs)]
#[argh(subcommand, name = "show")]
pub struct ToolShowCmd {
    /// name of the tool
    #[argh(positional)]
    pub name: String,
}

/// Add a tool. Each part is a path or `env:NAME`. Its secrets are hidden
/// from every run that is not granted it.
#[derive(FromArgs)]
#[argh(subcommand, name = "add")]
pub struct ToolAddCmd {
    /// a file or directory of the program itself; may be repeated
    #[argh(option)]
    pub program: Vec<String>,

    /// a part of its configuration; may be repeated
    #[argh(option)]
    pub config: Vec<String>,

    /// a credential it uses; may be repeated
    #[argh(option)]
    pub secret: Vec<String>,

    /// name of the tool
    #[argh(positional)]
    pub name: String,
}

/// Remove a tool that was added and that no identity is granted.
#[derive(FromArgs)]
#[argh(subcommand, name = "rm")]
pub struct ToolRmCmd {
    /// name of the tool
    #[argh(positional)]
    pub name: String,
}

/// Manage the identities in the identity store and what each is granted.
#[derive(FromArgs)]
#[argh(subcommand, name = "identity")]
pub struct IdentityCmd {
    #[argh(subcommand)]
    pub action: IdentityAction,
}

/// `identity` subcommands.
#[derive(FromArgs)]
#[argh(subcommand)]
pub enum IdentityAction {
    List(IdentityListCmd),
    Add(IdentityAddCmd),
    Rm(IdentityRmCmd),
    Grant(IdentityGrantCmd),
    Revoke(IdentityRevokeCmd),
    Show(IdentityShowCmd),
}

/// List the identities, each under its parent, with their grants.
#[derive(FromArgs)]
#[argh(subcommand, name = "list")]
pub struct IdentityListCmd {}

/// Add an identity. `agent/tests` is a child of `agent`, and is granted
/// only what `agent` is.
#[derive(FromArgs)]
#[argh(subcommand, name = "add")]
pub struct IdentityAddCmd {
    /// name of the identity
    #[argh(positional)]
    pub name: String,

    /// what to grant it: tools, paths, or `env:NAME`
    #[argh(positional)]
    pub grants: Vec<String>,
}

/// Remove an identity with no identity below it.
#[derive(FromArgs)]
#[argh(subcommand, name = "rm")]
pub struct IdentityRmCmd {
    /// name of the identity
    #[argh(positional)]
    pub name: String,
}

/// Grant tools to an identity, or paths, or `env:NAME`.
#[derive(FromArgs)]
#[argh(subcommand, name = "grant")]
pub struct IdentityGrantCmd {
    /// name of the identity
    #[argh(positional)]
    pub name: String,

    /// tools, paths, or `env:NAME`
    #[argh(positional)]
    pub grants: Vec<String>,
}

/// Revoke grants from an identity, and from the identities below it.
#[derive(FromArgs)]
#[argh(subcommand, name = "revoke")]
pub struct IdentityRevokeCmd {
    /// name of the identity
    #[argh(positional)]
    pub name: String,

    /// grants to revoke, written as they were granted
    #[argh(positional)]
    pub grants: Vec<String>,
}

/// Show who this sandbox runs as and what it is granted. Outside a run,
/// print nothing and exit with status 1.
#[derive(FromArgs)]
#[argh(subcommand, name = "show")]
pub struct IdentityShowCmd {}

/// Run a program.
#[derive(FromArgs)]
#[argh(subcommand, name = "run")]
pub struct RunCmd {
    /// translated-code cache capacity in MiB (default 256)
    #[argh(option)]
    pub code_cache_size: Option<usize>,

    /// how to sandbox the guest: `dbt` (the default) translates its code and
    /// confines control flow; `sud` runs it natively and traps only its
    /// system calls, with Linux's syscall user dispatch; `isolate` runs it
    /// natively in Linux namespaces with its root served over FUSE, and traps
    /// nothing (env: CHIMERA_BACKEND)
    #[argh(option, from_str_fn(parse_backend))]
    pub backend: Option<Backend>,

    /// the branch point: `host` for the live host (the default), a kept
    /// filesystem's id, or a path to a change-set directory — the run stacks
    /// a fresh change-set on it and the source stays untouched
    #[argh(option, short = 'f')]
    pub from: Option<String>,

    /// resume an existing filesystem — an id or a path, never `host` — so
    /// the run's changes accumulate into it (env: CHIMERA_FS)
    #[argh(option)]
    pub resume: Option<String>,

    /// discard the branch on exit instead of keeping it; refused with --resume
    #[argh(switch)]
    pub rm: bool,

    /// run without a branch: the guest mutates the live host directly
    #[argh(switch, long = "unsafe")]
    pub unsafe_: bool,

    /// leave the shell's default prompt unchanged
    #[argh(switch)]
    pub no_prompt: bool,

    /// run as this identity, with what it is granted; without one, the run
    /// is granted nothing
    #[argh(option, short = 'i')]
    pub ident: Option<String>,

    /// grant this run only: a tool, a path, or `env:NAME`; may
    /// be repeated
    #[argh(option)]
    pub allow: Vec<String>,

    /// the program and its arguments (default: a shell). Greedy: option
    /// parsing stops at the program token, so the guest's own flags need no `--`
    /// separator.
    #[argh(positional, greedy)]
    pub argv: Vec<String>,
}

/// Print version information.
#[derive(FromArgs)]
#[argh(subcommand, name = "version")]
pub struct VersionCmd {}

/// The sandbox a run uses: the interposition sandbox with one of its
/// execution backends, or the isolation sandbox.
#[derive(Clone, Copy, Debug)]
pub enum Backend {
    Interpose(chimera::Backend),
    Isolate,
}

impl Default for Backend {
    fn default() -> Self {
        Backend::Interpose(chimera::Backend::default())
    }
}

/// Parse a `--backend` or `CHIMERA_BACKEND` value.
pub fn parse_backend(value: &str) -> Result<Backend, String> {
    match value {
        "dbt" => Ok(Backend::Interpose(chimera::Backend::Translator)),
        "sud" => Ok(Backend::Interpose(chimera::Backend::SyscallUserDispatch)),
        "isolate" if cfg!(target_os = "linux") => Ok(Backend::Isolate),
        "isolate" => Err("the `isolate` backend needs Linux".into()),
        _ => Err(format!(
            "unknown backend `{value}`: expected `dbt`, `sud` or `isolate`"
        )),
    }
}
