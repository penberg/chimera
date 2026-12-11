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
    Secret(SecretCmd),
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

/// Manage the secrets in the identity store: host paths and environment
/// variables that a run as an identity sees only if the identity holds them.
#[derive(FromArgs)]
#[argh(subcommand, name = "secret")]
pub struct SecretCmd {
    #[argh(subcommand)]
    pub action: SecretAction,
}

/// `secret` subcommands.
#[derive(FromArgs)]
#[argh(subcommand)]
pub enum SecretAction {
    List(SecretListCmd),
    Add(SecretAddCmd),
    Rm(SecretRmCmd),
}

/// List the secrets.
#[derive(FromArgs)]
#[argh(subcommand, name = "list")]
pub struct SecretListCmd {}

/// Add a secret: a path, an environment variable, or both.
#[derive(FromArgs)]
#[argh(subcommand, name = "add")]
pub struct SecretAddCmd {
    /// file or directory that holds the secret, starting with / or ~/
    #[argh(option)]
    pub path: Option<String>,

    /// environment variable that holds the secret
    #[argh(option)]
    pub env: Option<String>,

    /// name of the secret
    #[argh(positional)]
    pub name: String,
}

/// Remove a secret no identity holds.
#[derive(FromArgs)]
#[argh(subcommand, name = "rm")]
pub struct SecretRmCmd {
    /// name of the secret
    #[argh(positional)]
    pub name: String,
}

/// Manage the identities in the identity store and the secrets each holds.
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
    Show(IdentityShowCmd),
}

/// List the identities, each under its parent.
#[derive(FromArgs)]
#[argh(subcommand, name = "list")]
pub struct IdentityListCmd {}

/// Add an identity.
#[derive(FromArgs)]
#[argh(subcommand, name = "add")]
pub struct IdentityAddCmd {
    /// identity this one descends from; it may hold only secrets its parent
    /// holds
    #[argh(option)]
    pub parent: Option<String>,

    /// comma-separated secrets the identity holds (default: none)
    #[argh(option, default = "String::new()")]
    pub secrets: String,

    /// name of the identity
    #[argh(positional)]
    pub name: String,
}

/// Remove an identity no other identity descends from.
#[derive(FromArgs)]
#[argh(subcommand, name = "rm")]
pub struct IdentityRmCmd {
    /// name of the identity
    #[argh(positional)]
    pub name: String,
}

/// Show the identity this sandbox runs as and the secrets it holds. Outside
/// a run as an identity, print nothing and exit with status 1.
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

    /// name the session: its filesystem is kept under this name instead of a
    /// generated id, so `--resume`, `--from` and the `fs` commands take the
    /// name; refused with --resume, and when the name is taken
    #[argh(option, short = 'n')]
    pub name: Option<String>,

    /// discard the branch on exit instead of keeping it; refused with --resume
    #[argh(switch)]
    pub rm: bool,

    /// run without a branch: the guest mutates the live host directly
    #[argh(switch, long = "unsafe")]
    pub unsafe_: bool,

    /// leave the shell's default prompt unchanged
    #[argh(switch)]
    pub no_prompt: bool,

    /// run as this identity: the home directory and the shared temporary
    /// directories are closed except for the paths of the secrets it holds,
    /// and the environment is cut down to a short list plus the secrets'
    /// variables
    #[argh(option, short = 'i')]
    pub identity: Option<String>,

    /// comma-separated secrets of the identity to keep (default: all it
    /// holds); `-s ""` keeps none
    #[argh(option, short = 's')]
    pub secrets: Option<String>,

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
