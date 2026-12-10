//! Guest threads: the kernel's per-thread state and the loop that drives a
//! thread's [`Backend`].
//!
//! [`Thread::run`] is the loop: deliver any pending guest signal, observe
//! process-wide stops, run the backend, and handle the [`Exit`] it returns — a
//! system call, a breakpoint, a fetch fault, or a safepoint — until the guest
//! issues `exit_group` or `exit`.

use std::{
    ffi::c_void,
    io, mem, ptr,
    sync::{Arc, MutexGuard, Once, atomic::Ordering, mpsc},
};

use crate::{
    Error, SystemCall,
    arch::{
        dispatch::{
            EXIT_KIND_BLOCK, R8, R9, R10, RAX, RDI, RDX, RSI, ThreadState, current_fs_base,
        },
        x86::sud,
    },
    backend::{self, Backend, Exit},
    process::Process,
    sys::{
        linux::signal::Signals,
        mmap::{AddressSpace, copy_from_guest, copy_to_guest},
    },
};

/// `SIGTRAP`, raised on a guest `int3`.
const SIGTRAP: u32 = 5;

/// Why [`Thread::run`] returned: the guest terminated, or it `execve`d and the
/// caller must load the new image and re-enter the thread on it.
pub enum ExitReason {
    /// The guest issued `exit`/`exit_group`. Carries the exit code.
    Exited(i32),
    /// A guest thread committed an `execve`/`execveat`: the validated, parsed
    /// replacement image is published on the shared [`Process`], and the
    /// caller must wait out the dissolving thread group, then install the
    /// image and re-enter the run (see `crate::sys::linux::exec`).
    Execve,
}

/// Removes a thread from the process's thread list when its run loop ends, on
/// every exit path. Holds the thread's identity — the address of its
/// `ThreadState`, stable across a fork where the TID is not — which
/// unregistration compares and never dereferences. See
/// [`Process::register_thread`].
struct ThreadGuard {
    process: Arc<Process>,
    state: *const ThreadState,
}

impl Drop for ThreadGuard {
    fn drop(&mut self) {
        self.process.unregister_thread(self.state);
    }
}

/// The `Thread` struct represents a guest thread: the per-thread register state
/// and a handle to the process-wide [`Process`] (the shared address space and
/// code cache) it runs in. The purpose of this struct is similar to the
/// `task_struct` in the Linux kernel. `running` and `exit_code` mirror the
/// kernel's task state: a syscall implementation can mark a thread done by
/// clearing `running` and recording an `exit_code`, and the run loop
/// terminates on its next iteration.
pub struct Thread {
    /// The backend that executes this thread's guest code. Declared before
    /// `state` so it drops first: the syscall user dispatch backend has given
    /// the kernel a pointer into the register file, its selector byte, and must
    /// withdraw it while the register file is still alive.
    backend: Box<dyn Backend>,
    pub state: Box<ThreadState>,
    /// The shared process state. Every thread of a guest process holds an `Arc`
    /// to the same `Process`, so they translate into and map within one address
    /// space.
    process: Arc<Process>,
    /// Per-process guest signal state: handler table, blocked mask, alt stack.
    signals: Signals,
    /// Whether the run loop should keep iterating. Set true on entry to
    /// [`Thread::run`]; cleared by the `exit`/`exit_group` syscall
    /// implementation in [`crate::syscall::syscall`].
    pub running: bool,
    /// The status code the run loop returns once `running` is cleared.
    pub exit_code: i32,
    /// Set when the most recently forwarded syscall returned `EINTR` and is
    /// restartable: `(resume rip after the syscall, original syscall number)`.
    /// Consumed at the next signal delivery to honor `SA_RESTART`. Cleared
    /// after every syscall, so it reflects only the immediately preceding one.
    restart: Option<(u64, u64)>,
    /// Guest address of this thread's `clear_child_tid` word, set by
    /// `set_tid_address` or a `clone` with `CLONE_CHILD_CLEARTID`. When the
    /// thread exits, the runtime zeroes this word and futex-wakes it, exactly as
    /// the kernel does — this is what a joiner (`pthread_join`) blocks on.
    clear_child_tid: Option<u64>,
    /// Whether this is the process's initial thread. The main thread's run
    /// returning ends the process, so when it exits on its own (`pthread_exit`)
    /// while siblings are still alive, it must wait for them rather than tear the
    /// process down. A `clone(CLONE_VM)` child is never main.
    is_main: bool,
    /// Write end of the report pipe a `vfork`/`posix_spawn` child uses to hand
    /// its `execve` outcome back to the parent that is blocked in the clone
    /// (see the spawn path in `crate::syscall`). Set only in such a child; its
    /// `execve` writes the outcome and closes it, so the parent — which mirrors
    /// `CLONE_VFORK` by blocking on the read end — can return the child PID or
    /// the exec errno synchronously.
    spawn_report_fd: Option<i32>,
    /// The errno of the spawn child's most recent failed `execve` attempt,
    /// reported to the parent only when the child exits without a committed
    /// exec (see [`Thread::report_spawn_failure`]).
    spawn_exec_errno: Option<i32>,
}

impl Thread {
    /// Create a new guest thread that runs in the given shared [`Process`]. The
    /// process's first thread is created with a fresh `Process`; future
    /// `clone(CLONE_VM)` siblings are created with a clone of this `Arc`, so
    /// they share the address space, code cache, and syscall handler.
    pub fn new(process: Arc<Process>, rip: u64, rsp: u64) -> Result<Self, Error> {
        let guest_fs_base = current_fs_base();
        let signals = Signals::new(Arc::clone(&process.sig_table));
        let mut thread = Self {
            state: ThreadState::new(),
            backend: backend::create(process.backend, Arc::clone(&process)),
            process,
            signals,
            running: false,
            exit_code: 0,
            restart: None,
            clear_child_tid: None,
            is_main: true,
            spawn_report_fd: None,
            spawn_exec_errno: None,
        };
        thread.state.pending_set = thread.signals.pending_set_ptr() as u64;
        thread.reset(rip, rsp, guest_fs_base);
        Ok(thread)
    }

    /// Assemble a thread from an already-built register state that runs in the
    /// given shared process. Used for `clone(CLONE_VM)` children: they inherit
    /// the parent's process (address space, code cache, handler) and a copy of
    /// its register file. The signal-disposition table is shared with the rest
    /// of the thread group (via the process), as POSIX requires; the per-thread
    /// blocked mask and alternate stack start cleared.
    /// `clear_child_tid` carries the `CLONE_CHILD_CLEARTID` word, if any.
    fn from_state(
        process: Arc<Process>,
        mut state: Box<ThreadState>,
        clear_child_tid: Option<u64>,
    ) -> Self {
        let signals = Signals::new(Arc::clone(&process.sig_table));
        state.pending_set = signals.pending_set_ptr() as u64;
        Self {
            state,
            backend: backend::create(process.backend, Arc::clone(&process)),
            process,
            signals,
            running: false,
            exit_code: 0,
            restart: None,
            clear_child_tid,
            is_main: false,
            spawn_report_fd: None,
            spawn_exec_errno: None,
        }
    }

    /// Whether this is (or has become) the process's initial thread; see
    /// [`Thread::reset_after_fork`] for how a clone child is promoted.
    pub fn is_main(&self) -> bool {
        self.is_main
    }

    /// Rebuild bookkeeping in the child of a fork. The caller is the child's
    /// only thread and its thread-group leader, whatever it was in the
    /// parent: its run returning must end the process with the guest's
    /// status, and its `execve` must take the image-installing path, so it
    /// is promoted to main and the copied [`Process`] group state is reset
    /// around it.
    pub fn reset_after_fork(&mut self) {
        // The guest-copy pid cache still holds the parent's pid; drop it
        // before anything reads guest memory in the child.
        crate::sys::mmap::reset_cached_pid();
        self.is_main = true;
        self.state.tid.store(
            unsafe { libc::syscall(libc::SYS_gettid) } as i32,
            Ordering::Release,
        );
        self.process.reset_after_fork(&self.state);
        // The child is a new host thread in a new process, and the kernel
        // copies a backend's per-task setup (syscall user dispatch) no more than
        // a thread's, so attach again before the child runs guest code.
        if let Err(err) = self.backend.attach(&mut self.state) {
            eprintln!("chimera: fork child: {err}");
            std::process::exit(127);
        }
    }

    /// Record this thread's `clear_child_tid` word (from `set_tid_address`). A
    /// null pointer clears it. Returns the caller's TID (its host `gettid`), the
    /// way the kernel's `set_tid_address` does.
    pub fn set_clear_child_tid(&mut self, addr: u64) -> i64 {
        self.clear_child_tid = (addr != 0).then_some(addr);
        unsafe { libc::syscall(libc::SYS_gettid) }
    }

    /// On thread exit, honor `CLONE_CHILD_CLEARTID`/`set_tid_address`: zero the
    /// `clear_child_tid` word and wake one futex waiter on it, just as the kernel
    /// does for a real task. A `pthread_join` blocked on that word (the joined
    /// thread's TID slot) then returns. The wake is non-private, matching the
    /// kernel's clear-child-tid wake and glibc's wait on it.
    ///
    /// The word is guest memory the guest may have unmapped by now, so the
    /// store is a fault-safe best-effort write, exactly the kernel's exit
    /// path: its `put_user(0, clear_child_tid)` is unchecked, the futex wake
    /// is attempted regardless (`FUTEX_WAKE` on a bad address just returns
    /// `EFAULT`), and the thread exits either way.
    fn clear_tid_and_wake(&self) {
        let Some(addr) = self.clear_child_tid else {
            return;
        };
        copy_to_guest(addr, &0u32.to_ne_bytes());
        unsafe {
            libc::syscall(libc::SYS_futex, addr, libc::FUTEX_WAKE, 1, 0, 0, 0);
        }
    }

    /// Service a `clone`/`clone3` that creates a new thread of this process
    /// (the `CLONE_THREAD` shape, which the kernel requires to include
    /// `CLONE_SIGHAND` and `CLONE_VM`). Chimera cannot forward it: the host
    /// kernel would run guest code on the new task natively, outside the
    /// translator. Instead it spawns a host thread that runs the child guest
    /// in the shared process, and returns the child's kernel TID to the
    /// parent. The guest-visible TID is
    /// the host TID, so the guest's later `futex`/`tgkill` on it reach this host
    /// thread. On spawn failure it returns `-EAGAIN`.
    ///
    /// `child_stack` is the child's stack pointer (its top); the child resumes
    /// at the same post-syscall PC as the parent with `rax = 0` and its own
    /// stack (see [`ThreadState::clone_for_child`]). The remaining arguments are
    /// the thread-ID and TLS words the relevant flags select.
    fn spawn_clone(
        &self,
        flags: u64,
        child_stack: u64,
        parent_tid: u64,
        child_tid: u64,
        tls: u64,
    ) -> i64 {
        // `CLONE_SETTLS` gives the child its own thread pointer; without it the
        // child inherits the parent's FS base, as the kernel does. This is how
        // each pthread gets private TLS.
        let settls = (flags & libc::CLONE_SETTLS as u64 != 0).then_some(tls);
        // `CLONE_CHILD_CLEARTID` registers a word the runtime zeroes and wakes
        // when the child exits (the basis of `pthread_join`).
        let clear_child_tid =
            (flags & libc::CLONE_CHILD_CLEARTID as u64 != 0 && child_tid != 0).then_some(child_tid);
        let child_state = self.state.clone_for_child(child_stack, settls);
        let process = Arc::clone(&self.process);

        // The parent needs the child's kernel TID to return from `clone`, but
        // only the child can read its own `gettid`, so hand it back over a
        // one-shot channel and block until it arrives.
        let (tx, rx) = mpsc::channel::<i64>();
        let spawned = spawn_detached(move || {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i64;
            // Replicate the kernel's set-TID writes *before* running any guest
            // code. The kernel populates the TID word(s) at clone time, so the
            // child observes its own TID from the first instruction. glibc
            // points these at `&pd->tid` (the thread's TCB identity) and reads
            // it during early thread setup; it is also the thread's identity
            // for, e.g., `pthread_rwlock` writer ownership (`__cur_writer`).
            // Writing from the parent after the child is already running would
            // race those reads with a stale TID.
            // Both words are guest-controlled addresses, so the stores are
            // fault-safe best-effort writes, matching the kernel exactly:
            // its `put_user` for the set-TID words is unchecked, and a
            // clone whose TID pointers are bogus still succeeds with the
            // writes silently skipped (verified natively).
            if tid > 0 {
                if flags & libc::CLONE_PARENT_SETTID as u64 != 0 {
                    copy_to_guest(parent_tid, &(tid as i32).to_ne_bytes());
                }
                if flags & libc::CLONE_CHILD_SETTID as u64 != 0 {
                    copy_to_guest(child_tid, &(tid as i32).to_ne_bytes());
                }
            }
            // Join the thread list before the parent's `clone` returns. A
            // parent that then ends its own thread (`pthread_exit` from
            // main) waits for every thread on the list; a child not yet on
            // it would be left behind as the process exits.
            let mut child = Thread::from_state(process, child_state, clear_child_tid);
            child.register();
            // A failed send means the parent already gave up; nothing to do.
            let _ = tx.send(tid);
            // The child runs until its guest issues `exit`/`exit_group`,
            // which returns the run loop and ends this host thread — the
            // rest of the process keeps running.
            let reason = child.run();
            // A fork inside this thread made it the main — and only —
            // thread of a new process (see `Thread::reset_after_fork`).
            // This host thread is all that child process has, so drive it
            // the way `execv` drives the initial thread — installing any
            // committed execve image and re-entering — and end the
            // process with the guest's status. Nothing to clear-and-wake:
            // a fork child has no joiner inside it.
            if child.is_main()
                && let Ok(reason) = reason
            {
                let code =
                    crate::sys::linux::exec::drive(&mut child, reason).unwrap_or_else(|err| {
                        eprintln!("chimera: fork child failed: {err}");
                        127
                    });
                std::process::exit(code);
            }
            // Honor CLONE_CHILD_CLEARTID: clear the word and wake a joiner.
            child.clear_tid_and_wake();
        });

        match spawned {
            // The host thread is detached and reclaims itself when its closure
            // returns. The child is tracked by its kernel TID through the
            // shared address space, never by a retained handle (an
            // accumulating roster would leak under thread churn).
            Ok(()) => rx.recv().unwrap_or(-(libc::EAGAIN as i64)),
            Err(_) => -(libc::EAGAIN as i64),
        }
    }

    /// `clone(CLONE_VM)`: the arguments are in registers. `args[1]` is the child
    /// stack pointer; `args[2..=4]` are `parent_tid`, `child_tid`, `tls`.
    pub fn clone_vm(&self, args: &[u64; 8]) -> i64 {
        self.spawn_clone(args[0], args[1], args[2], args[3], args[4])
    }

    /// `clone3(CLONE_VM)`: the arguments come from the base `clone_args`
    /// struct already copied out of guest memory by [`read_clone3_args`], as
    /// 8 `u64` fields (uapi `<linux/sched.h>` order): flags, pidfd, child_tid,
    /// parent_tid, exit_signal, stack, stack_size, tls. Unlike `clone`, the
    /// `stack` field is the *lowest* address of the child stack and
    /// `stack_size` its length, so the child's stack pointer is their sum.
    /// Modern glibc's `pthread_create` takes this path.
    pub fn clone3_vm(&self, args: &[u64; 8]) -> i64 {
        let flags = args[0];
        let child_tid = args[2];
        let parent_tid = args[3];
        let child_stack = args[5].wrapping_add(args[6]); // stack + stack_size
        let tls = args[7];
        self.spawn_clone(flags, child_stack, parent_tid, child_tid, tls)
    }

    /// Reset the thread to a new entry point and a stack.
    pub fn reset(&mut self, rip: u64, rsp: u64, guest_fs_base: u64) {
        self.addr_space().reset();
        self.state.reset(rip, rsp, guest_fs_base);
        self.running = false;
        self.exit_code = 0;
    }

    /// Lock and return the shared guest address space. The guard must be dropped
    /// before re-entering the cache or issuing a blocking syscall — never held
    /// across `dispatch()`.
    pub fn addr_space(&self) -> MutexGuard<'_, AddressSpace> {
        self.process.addr_space.lock().unwrap()
    }

    /// The shared process [`Process`] this thread runs in. Used by the syscall
    /// layer to publish a process-wide `exit_group` request.
    pub fn process(&self) -> &Process {
        &self.process
    }

    pub fn signals_mut(&mut self) -> &mut Signals {
        &mut self.signals
    }

    /// Record the write end of a spawn child's `execve`-outcome report pipe.
    pub fn set_spawn_report_fd(&mut self, fd: i32) {
        self.spawn_report_fd = Some(fd);
        self.spawn_exec_errno = None;
    }

    /// A spawn child's `execve` succeeded: close the report pipe so the parent
    /// blocked on its read end sees EOF and returns the child PID. A no-op on a
    /// thread that is not a spawn child.
    pub fn report_spawn_success(&mut self) {
        if let Some(fd) = self.spawn_report_fd.take() {
            unsafe { libc::close(fd) };
        }
    }

    /// A spawn child's `execve` failed. Not reported to the parent yet: glibc's
    /// `posix_spawnp` walks `$PATH` inside the child, issuing one `execve` per
    /// candidate, so a failure may be followed by a retry that succeeds —
    /// natively the parent learns the errno from the `CLONE_VM`-shared spawn
    /// state only once the vfork child dies. The last failure becomes final
    /// when the child exits without a committed exec
    /// ([`Thread::report_spawn_exit`]).
    pub fn report_spawn_failure(&mut self, errno: i32) {
        if self.spawn_report_fd.is_some() {
            self.spawn_exec_errno = Some(errno);
        }
    }

    /// A spawn child is exiting without a committed `execve`: send the last
    /// exec failure, if any, to the blocked parent (which returns it from
    /// `posix_spawn`) and close the pipe. A child that never attempted an exec
    /// reports nothing — the parent sees EOF, returns the PID, and the exit
    /// status travels through `waitpid` as `CLONE_VFORK` semantics demand. A
    /// no-op on a thread that is not a spawn child.
    pub fn report_spawn_exit(&mut self) {
        if let Some(fd) = self.spawn_report_fd.take() {
            if let Some(errno) = self.spawn_exec_errno.take() {
                let bytes = errno.to_ne_bytes();
                unsafe {
                    libc::write(fd, bytes.as_ptr().cast(), bytes.len());
                }
            }
            unsafe { libc::close(fd) };
        }
    }

    /// Restore the pre-signal guest context on a guest `rt_sigreturn`.
    pub fn sigreturn(&mut self) {
        let state = &mut *self.state;
        self.signals.restore(state);
    }

    /// Deliver one pending, unblocked guest signal at a safe point (a block
    /// boundary), building its frame and redirecting the guest to the handler.
    /// Entry into the handler then happens through the normal `dispatch` path.
    fn deliver_pending_signals(&mut self) {
        if let Some(signo) = self.signals.pending_take_one() {
            let restart = self.restart.take();
            let state = &mut *self.state;
            self.signals.deliver(state, signo, restart);
        }
    }

    /// Recompute the safepoint exit flag the translated loop-closing polls read.
    /// It is set exactly when a signal is pending and not blocked, so a fully
    /// linked guest loop is forced back into this run loop within one iteration to
    /// deliver it; once nothing is deliverable it clears, leaving warm loops
    /// poll-free at runtime. Clear first, then re-arm only if deliverable — never
    /// re-clearing — so a same-thread catcher that sets the flag from a signal
    /// handler between the clear and the recheck is not lost. The `compiler_fence`
    /// keeps the clear ordered before the recheck (signal delivery on this thread
    /// is itself a serialization point, so no CPU fence is needed).
    fn refresh_exit_requested(&mut self) {
        self.state.exit_requested.store(0, Ordering::Relaxed);
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        let deliverable = self.signals.pending_snapshot() & !self.signals.blocked;
        if deliverable != 0 {
            self.state.exit_requested.store(1, Ordering::Relaxed);
        }
    }

    /// Publish the calling host thread's TID as this thread's and add the
    /// thread to the process's thread list, if it is not already there.
    fn register(&self) {
        self.state.tid.store(
            unsafe { libc::syscall(libc::SYS_gettid) } as i32,
            Ordering::Release,
        );
        self.process.register_thread(&self.state);
    }

    /// Set the thread's entry registers for a freshly mapped image, without
    /// touching its address space. Used to re-enter after an `execve` once the
    /// caller has torn down the old image and mapped the new one.
    pub fn enter(&mut self, rip: u64, rsp: u64) {
        self.state.reset(rip, rsp, current_fs_base());
    }

    /// Run the guest using the thread's current entry state. Returns when the
    /// guest issues `exit`/`exit_group` (with the code) or an allowed
    /// `execve`/`execveat` (for the caller to act on); neither syscall is
    /// forwarded to the host kernel. The handler observes the call first. The
    /// embedder's handler is reached through the shared [`Process`].
    pub fn run(&mut self) -> Result<ExitReason, Error> {
        // Join the thread list so a sibling's process-wide stop can reach
        // this thread: the interrupt signal if it parks in a host syscall, the
        // registered `exit_requested` safepoint slot if it is executing fully
        // linked translated code. A `clone` child is already on it (see
        // `spawn_clone`). The guard removes it on every exit path (including
        // the `execve` early return and a failed setup below).
        self.register();
        let _thread_guard = ThreadGuard {
            process: Arc::clone(&self.process),
            state: &*self.state,
        };

        self.state.install_gs()?;
        self.state.capture_chimera_fs();
        self.signals.mirror_host_mask();
        self.running = true;

        self.backend.attach(&mut self.state)?;

        while self.running {
            self.deliver_pending_signals();
            self.refresh_exit_requested();

            // Observe a sibling's process-wide stop only after
            // `refresh_exit_requested`: the refresh clears this thread's
            // safepoint slot, so checking first would open a window where a
            // stop armed between the check and the clear is wiped — the flag
            // already checked, the slot no longer set — and a fully linked
            // loop runs on unwatched. Checked in this order, a stop armed
            // before the refresh is caught by these flags, and one armed
            // after it leaves the slot set for the in-cache polls.
            //
            // Another thread may have issued `exit_group`, which ends the
            // whole thread group: stop with the process-wide code so the main
            // thread returns it from the run and the process exits.
            if self.process.is_exiting() {
                self.exit_code = self.process.exit_code.load(Ordering::Relaxed);
                break;
            }
            // A sibling committed an `execve`: the thread group is dissolving,
            // the way Linux's `de_thread` kills every other thread before a
            // new image is installed. Stop at this boundary — a worker's stop
            // ends its host thread; the main thread hands the run over to the
            // exec driver below.
            if self.process.exec_pending() {
                break;
            }

            match self.backend.run(&mut self.state) {
                Exit::Syscall => {
                    if let Some(reason) = self.handle_syscall() {
                        return Ok(reason);
                    }
                }
                // A guest `int3`, with `rip` already at the instruction after
                // the breakpoint. Raise SIGTRAP: it enters the guest's
                // handler, or (default action) terminates the process with a
                // faithful SIGTRAP status.
                Exit::Breakpoint => {
                    let restart = self.restart.take();
                    let state = &mut *self.state;
                    self.signals.deliver(state, SIGTRAP, restart);
                }
                // The guest jumped to unmapped memory — a wild indirect branch
                // through a corrupted pointer, say. Natively the fetch faults;
                // raise the same SIGSEGV: it enters the guest's handler, or
                // (default action) terminates the process faithfully.
                Exit::FetchFault => {
                    let restart = self.restart.take();
                    let state = &mut *self.state;
                    self.signals.deliver_fetch_fault(state, restart);
                }
                Exit::Safepoint => {}
            }
        }
        // Absent an `exit_group`, the kernel reports the status of the last
        // thread to exit as the process's `wait(2)` status, so every thread
        // records its own on the way out — while it is still in the thread list.
        self.process.record_exit_status(self.exit_code);
        if self.is_main {
            // A committed execve dissolves the group instead of ending the
            // process: hand the run to the exec driver, which waits out the
            // last sibling and installs the published image.
            if self.process.exec_pending() {
                return Ok(ExitReason::Execve);
            }
            // The main thread's run returning ends the process. If it exited
            // on its own (`pthread_exit` / thread-local `exit` / raw
            // `SYS_exit`) rather than via a process-wide `exit_group`, POSIX
            // keeps the process alive until the last thread finishes — so wait
            // for the siblings and adopt the final status: the last exiter's
            // (this thread's own, just recorded, if no sibling outlives it),
            // or an `exit_group`'s code. A sibling may also commit an execve
            // while this thread waits; the group then dissolves into the new
            // image rather than exiting.
            if !self.process.is_exiting() {
                self.exit_code = self.process.wait_for_others(&self.state);
                if self.process.exec_pending() {
                    return Ok(ExitReason::Execve);
                }
            }
        }
        Ok(ExitReason::Exited(self.exit_code))
    }

    /// Service the syscall that just exited the cache. Returns `Some` only when
    /// the guest issued an allowed `execve`/`execveat`, in which case the run
    /// loop hands the request back to its caller to re-enter on the new image.
    fn handle_syscall(&mut self) -> Option<ExitReason> {
        let number = self.state.regs[RAX];
        // The x86-64 syscall ABI passes six register arguments; the last two
        // slots stay zero (`SystemCall` carries eight for arm64's Mach traps).
        let args = [
            self.state.regs[RDI],
            self.state.regs[RSI],
            self.state.regs[RDX],
            self.state.regs[R10],
            self.state.regs[R8],
            self.state.regs[R9],
            0,
            0,
        ];
        let mut call = SystemCall::new(number, args);
        // Clone the `Arc` so the handler borrow comes from the local handle
        // rather than `self`, leaving `self` free to be passed mutably to the
        // syscall driver.
        let process = self.process.clone();
        crate::syscall::syscall(self, &mut call, process.handler.as_ref());
        let result = call.return_value();
        crate::sys::write_syscall_result(&mut self.state, &call);

        // Record a restart candidate for SA_RESTART: a forwarded slow syscall
        // interrupted by a signal returns EINTR, and the dispatcher must be able
        // to re-issue it if the delivered handler asked to restart. `state.rip`
        // is the instruction after the `syscall` (the syscall is 2 bytes wide).
        // The never-restart interfaces always surface EINTR, so they are
        // excluded here. Cleared on any other syscall outcome.
        self.restart = if result == -(libc::EINTR as i64) && !never_restart(number) {
            Some((self.state.rip, number))
        } else {
            None
        };

        if (number == libc::SYS_execve as u64 || number == libc::SYS_execveat as u64)
            && self.process.exec_pending()
        {
            // Only a committed exec leaves the run — a failed one already
            // wrote `-errno` into rax above and the guest just resumes. The
            // calling thread's own stop mirrors `de_thread`: a worker
            // dissolves (its image request is already published, and the main
            // thread picks it up at its next boundary), while the main thread
            // returns to the exec driver to install the new image itself.
            if self.is_main {
                return Some(ExitReason::Execve);
            }
            self.running = false;
        }
        None
    }
}

/// Run `f` on a detached host thread named `chimera-guest`, created with
/// `pthread_create` rather than `std::thread`. Every `std::thread` takes a
/// process-wide lock inside std (the stack-overflow handler's thread-info
/// map) as it starts and as it exits, and std offers no way to hold it
/// across a fork. A guest that forks while a sibling thread starts or exits
/// would copy that lock held into the child, which then hangs the first
/// time it takes it: when it creates a thread, or when its process exits
/// through std's runtime cleanup.
fn spawn_detached<F: FnOnce() + Send + 'static>(f: F) -> io::Result<()> {
    extern "C" fn start<F: FnOnce()>(arg: *mut c_void) -> *mut c_void {
        // SAFETY: `arg` is the `Box<F>` leaked below, handed over exactly once.
        let f = unsafe { Box::from_raw(arg.cast::<F>()) };
        unsafe { libc::pthread_setname_np(libc::pthread_self(), c"chimera-guest".as_ptr()) };
        f();
        ptr::null_mut()
    }

    let arg = Box::into_raw(Box::new(f));
    unsafe {
        let mut attr: libc::pthread_attr_t = mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        let mut thread: libc::pthread_t = mem::zeroed();
        let rc = libc::pthread_create(&mut thread, &attr, start::<F>, arg.cast());
        libc::pthread_attr_destroy(&mut attr);
        if rc != 0 {
            drop(Box::from_raw(arg));
            return Err(io::Error::from_raw_os_error(rc));
        }
    }
    Ok(())
}

/// The base `struct clone_args` (`CLONE_ARGS_SIZE_VER0`): the 8 `u64` fields
/// every `clone3` must supply. The kernel rejects a smaller struct with
/// `EINVAL` and one larger than a page with `E2BIG`.
const CLONE_ARGS_SIZE_VER0: u64 = 64;
pub const CLONE_ARGS_SIZE_MAX: u64 = 4096;

/// Copy the base `clone_args` struct a `clone3` points at out of guest
/// memory, fault-safely (see [`copy_from_guest`]). `None` — returned for an
/// unreadable struct and for a guest-declared `size` outside the kernel's
/// accepted range — tells the caller to forward the call, so the kernel
/// reports the authoritative error (`EFAULT`, `EINVAL`, `E2BIG`) exactly as
/// it would natively.
pub fn read_clone3_args(args_ptr: u64, size: u64) -> Option<[u64; 8]> {
    if !(CLONE_ARGS_SIZE_VER0..=CLONE_ARGS_SIZE_MAX).contains(&size) {
        return None;
    }
    let mut raw = [0u8; CLONE_ARGS_SIZE_VER0 as usize];
    if !copy_from_guest(args_ptr, &mut raw) {
        return None;
    }
    let mut args = [0u64; 8];
    for (slot, chunk) in args.iter_mut().zip(raw.chunks_exact(8)) {
        *slot = u64::from_ne_bytes(chunk.try_into().unwrap());
    }
    Some(args)
}

/// Whether a syscall interrupted by a signal must always fail with `EINTR`,
/// never restarting even under `SA_RESTART`. These are the interfaces the kernel
/// documents as non-restartable (`signal(7)`): the signal/event waits, the
/// multiplexing calls, sleeps, and System V IPC. Any other interrupted slow
/// syscall is a restart candidate.
fn never_restart(number: u64) -> bool {
    matches!(
        number as i64,
        libc::SYS_pause
            | libc::SYS_rt_sigsuspend
            | libc::SYS_rt_sigtimedwait
            | libc::SYS_poll
            | libc::SYS_ppoll
            | libc::SYS_select
            | libc::SYS_pselect6
            | libc::SYS_epoll_wait
            | libc::SYS_epoll_pwait
            | libc::SYS_nanosleep
            | libc::SYS_clock_nanosleep
            | libc::SYS_msgrcv
            | libc::SYS_msgsnd
            | libc::SYS_semop
            | libc::SYS_semtimedop
            | libc::SYS_io_getevents
    )
}

// === Thread interruption ===
//
// The Linux primitive for forcing a guest thread to its run-loop boundary: a
// reserved real-time signal delivered with `tgkill`. Its handler is installed
// without `SA_RESTART`, so the kernel interrupts a thread parked in a blocking
// host syscall — it returns `EINTR` and re-checks the process exit/exec flags
// — and it preempts a thread running guest code natively, which polls nothing.
//
// Chimera reaches this behind the neutral `sys::thread` name; a second host
// supplies its own `interrupt`/`reserved_signal` (Darwin: `pthread_kill`).

/// Host signal Chimera reserves to stop a guest thread. The highest real-time
/// signal is the one least likely to collide with a signal the guest itself
/// installs.
pub fn reserved_signal() -> libc::c_int {
    libc::SIGRTMAX()
}

extern "C" fn on_interrupt(_sig: libc::c_int, _info: *mut libc::siginfo_t, uc: *mut c_void) {
    // A thread running guest code natively has no safepoint to reach, so the
    // signal is its safepoint.
    sud::preempt(uc, EXIT_KIND_BLOCK);
}

static INSTALL_INTERRUPT: Once = Once::new();

/// Install the handler for [`reserved_signal`] once per process.
pub fn install_interrupt_handler() {
    INSTALL_INTERRUPT.call_once(reinstall_interrupt_handler);
}

/// Install the handler for [`reserved_signal`] over whatever holds its slot.
/// The handler carries no `SA_RESTART`, so a parked syscall surfaces `EINTR`
/// rather than silently restarting.
pub fn reinstall_interrupt_handler() {
    unsafe {
        let mut sa: libc::sigaction = mem::zeroed();
        sa.sa_sigaction = on_interrupt as *const () as usize;
        libc::sigfillset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        libc::sigaction(reserved_signal(), &sa, ptr::null_mut());
    }
}

/// Force the guest thread with kernel id `tid` to its run-loop boundary by
/// delivering [`reserved_signal`] to it. A thread parked in a blocking host
/// syscall returns `EINTR`; one executing translated code is already pulled
/// out by its armed safepoint slot, which the caller sets before calling here.
pub fn interrupt(tid: i32) {
    unsafe {
        let pid = libc::getpid();
        libc::syscall(libc::SYS_tgkill, pid, tid, reserved_signal());
    }
}
