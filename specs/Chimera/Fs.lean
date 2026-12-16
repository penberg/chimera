/-!
# The filesystem

A guest does not write to the host's files. Under `chimera run` it works
in a *branch* of the host: it sees the host's files as they are, and every
change it makes is kept apart from them, in a *delta*.

## Intents

1. **Filesystem access is copy-on-write.** A guest sees an ordinary
   filesystem: it can create, write and remove as it likes, and what it
   sees afterwards is what an ordinary filesystem would show. The host is
   as it was. The one exception is `--unsafe`, which the user has to spell
   out: then there is no branch, and the guest changes the host itself.

## The design

A run has the host's files and, unless it is `--unsafe`, a delta. The
delta says one of three things about a path: nothing, that a file is
there, or that nothing is there. The last is a *whiteout*.

What the guest sees is the two *merged*: where the delta says something
about a path, that is what the guest sees there, and where it says
nothing, the guest sees the host.

Every operation is decided on what the guest sees and recorded in the
delta. Creating a file puts it in the delta. Writing a file of the host
puts the changed file in the delta, which is the copy of copy-on-write.
Removing a file puts a whiteout over it. A directory is removed only
when the guest sees nothing in it.

Under `--unsafe` there is no delta, and every operation is on the host.

See `fs/overlayfs.rs`, and `cli/cmd/run/mod.rs` for `--unsafe`.

## Out of scope

- **How the delta is stored.** Chimera keeps the delta as a directory of
  real files, and drops a whiteout it no longer needs. Here the delta is
  only what it says about each path.
- **Renaming, linking and attributes.** The operations here are creating,
  writing and removing.
- **Which of the host's files a run is shown**, and the kernel's own
  trees, `/proc` and `/sys`, which are not files to copy.
- **Applying a delta to the host**, which is how the user adopts what a
  run changed.
-/

namespace Chimera.Fs

/-! ## Paths and files

A path is the list of its names from the root, so `/etc/hosts` is
`["etc", "hosts"]` and `/` is `[]`. `a <+: p` says that `a` is a prefix
of `p`: that `p` is `a` or below it.
-/

/-- A `Path` is the names that lead to a file, from the root. -/
abbrev Path := List String

/-- `at` is the path written with slashes, for the examples. -/
def «at» (written : String) : Path := (written.splitOn "/").filter (· ≠ "")

#guard «at» "/etc/hosts" = ["etc", "hosts"]
#guard «at» "/" = []

/-- A `Node` is a file: a regular `file` and its `content`, a `dir`, or a
sym`link` and its `target`. -/
inductive Node where
  | file (content : String)
  | dir
  | link (target : String)
  deriving DecidableEq, Repr

/-- A `Tree` is the files of a filesystem, each at its path. -/
abbrev Tree := List (Path × Node)

namespace Tree

/-- `of` is the tree with the `files` listed, and the root directory. -/
def of (files : List (Path × Node)) : Tree := ([], .dir) :: files

/-- `get?` is the file at `p`, if there is one. -/
def get? (t : Tree) (p : Path) : Option Node := (t.find? (·.1 == p)).map (·.2)

/-- `holds` is whether there is a file below `p`. -/
def holds (t : Tree) (p : Path) : Bool := t.any fun e => p <+: e.1 && e.1 != p

/-- `remove` is the tree without the file at `p`. -/
def remove (t : Tree) (p : Path) : Tree := t.filter (·.1 ≠ p)

/-- `set` is the tree with the file `n` at `p`. -/
def set (t : Tree) (p : Path) (n : Node) : Tree := (p, n) :: t.remove p

end Tree

/-! ## An ordinary filesystem

This is what a guest expects of a filesystem, with no branch in sight. An
operation that cannot be done is refused, and leaves the tree as it was.
-/

/-- An `Op` is an operation of the guest: `create` the file `n` at `p`;
`write` the `content` of the regular file at `p`; `remove` the file at
`p`. -/
inductive Op where
  | create (p : Path) (n : Node)
  | write (p : Path) (content : String)
  | remove (p : Path)
  deriving Repr

namespace Tree

/-- `can` is whether `op` can be done. A file is created in a directory,
where there is none. Only a regular file is written. A file is removed if
it is there, is not the root, and holds nothing. -/
def can (t : Tree) : Op → Bool
  | .create p _ => t.get? p.dropLast == some .dir && t.get? p == none
  | .write p _ =>
    match t.get? p with
    | some (.file _) => true
    | _ => false
  | .remove p => p != [] && (t.get? p).isSome && !t.holds p

/-- `apply` is the tree after `op`, which can be done. -/
def apply (t : Tree) : Op → Tree
  | .create p n => t.set p n
  | .write p content => t.set p (.file content)
  | .remove p => t.remove p

/-- `step` is the tree after `op`, if it can be done, and the tree as it
was if not. -/
def step (t : Tree) (op : Op) : Tree := if t.can op then t.apply op else t

/-- `run` is the tree after each of `ops` in turn. -/
def run (t : Tree) (ops : List Op) : Tree := ops.foldl step t

end Tree

/-! ## The delta -/

/-- A `Change` is what a delta says about a path: `put` says the file `n`
is there; `whiteout` says nothing is there. -/
inductive Change where
  | put (n : Node)
  | whiteout
  deriving DecidableEq, Repr

/-- `node?` is the file a change says is there, if it says one is. -/
def Change.node? : Change → Option Node
  | .put n => some n
  | .whiteout => none

/-- A `Delta` is the changes of a branch: what it says about each path it
says something about. -/
abbrev Delta := List (Path × Change)

namespace Delta

/-- `empty` is the delta of a fresh branch, which says nothing. -/
def empty : Delta := []

/-- `get?` is what the delta says about `p`, if anything. -/
def get? (d : Delta) (p : Path) : Option Change := (d.find? (·.1 == p)).map (·.2)

/-- `set` is the delta that says `c` about `p`, and the rest as before. -/
def set (d : Delta) (p : Path) (c : Change) : Delta := (p, c) :: d.filter (·.1 ≠ p)

/-- `record` is the delta with `op` recorded: a file created or written
is put, and a file removed is whited out. -/
def record (d : Delta) : Op → Delta
  | .create p n => d.set p (.put n)
  | .write p content => d.set p (.put (.file content))
  | .remove p => d.set p .whiteout

end Delta

/-- `merged` is what a guest sees of the `host` through the delta `d`:
the files the delta puts, and the host's files that the delta says
nothing about. -/
def merged (host : Tree) (d : Delta) : Tree :=
  d.filterMap (fun e => e.2.node?.map (e.1, ·)) ++ host.filter fun e => (d.get? e.1).isNone

/-- `Delta.step` is the delta after `op`, over the `host`. Whether the
operation can be done is decided on what the guest sees, and only the
delta changes. -/
def Delta.step (host : Tree) (d : Delta) (op : Op) : Delta :=
  if (merged host d).can op then d.record op else d

/-! ## A run -/

/-- A `Run` is the `host`'s files and the `delta` of the branch the guest
works in. Under `--unsafe` there is no delta. -/
structure Run where
  host : Tree
  delta : Option Delta

namespace Run

/-- `start` is a run on the `host`: in a fresh branch, or in none if it
is `--unsafe`. -/
def start (host : Tree) (isUnsafe : Bool := false) : Run where
  host := host
  delta := if isUnsafe then none else some Delta.empty

/-- `sees` is the files the guest sees. -/
def sees (r : Run) : Tree :=
  match r.delta with
  | some d => merged r.host d
  | none => r.host

/-- `can` is whether the guest can do `op`. -/
def can (r : Run) (op : Op) : Bool := r.sees.can op

/-- `step` is the run after the guest's `op`: on the delta if there is
one, and on the host if there is none. -/
def step (r : Run) (op : Op) : Run :=
  match r.delta with
  | some d => { r with delta := some (d.step r.host op) }
  | none => { r with host := r.host.step op }

/-- `run` is the run after each of `ops` in turn. -/
def run (r : Run) (ops : List Op) : Run := ops.foldl step r

end Run

/-! ## An example

A guest edits one file of the host, removes its SSH key, and leaves
notes in a directory of its own.
-/

def host : Tree := .of [
  («at» "/etc", .dir), («at» "/etc/hosts", .file "localhost"),
  («at» "/home", .dir), («at» "/home/you", .dir),
  («at» "/home/you/.ssh", .dir), («at» "/home/you/.ssh/id_ed25519", .file "key")]

def session : List Op := [
  .write («at» "/etc/hosts") "example.com",
  .remove («at» "/home/you/.ssh/id_ed25519"),
  .remove («at» "/home/you/.ssh"),
  .create («at» "/home/you/notes") .dir,
  .create («at» "/home/you/notes/todo") (.file ""),
  .write («at» "/home/you/notes/todo") "ship it"]

def branched : Run := (Run.start host).run session

-- The guest sees what it did.
#guard branched.sees.get? («at» "/etc/hosts") = some (.file "example.com")
#guard branched.sees.get? («at» "/home/you/.ssh") = none
#guard branched.sees.get? («at» "/home/you/.ssh/id_ed25519") = none
#guard branched.sees.get? («at» "/home/you/notes/todo") = some (.file "ship it")
-- It sees the rest of the host as it is.
#guard branched.sees.get? («at» "/home/you") = some .dir
-- The host is as it was.
#guard branched.host.get? («at» "/etc/hosts") = some (.file "localhost")
#guard branched.host.get? («at» "/home/you/.ssh/id_ed25519") = some (.file "key")
#guard branched.host.get? («at» "/home/you/notes") = none

-- What cannot be done on an ordinary filesystem cannot be done here: a
-- file below a file, a file that is there already, a write to a
-- directory, the removal of a directory that holds something.
#guard !(Run.start host).can (.create («at» "/etc/hosts/x") .dir)
#guard !(Run.start host).can (.create («at» "/etc") (.file ""))
#guard !(Run.start host).can (.write («at» "/etc") "x")
#guard !(Run.start host).can (.remove («at» "/home/you/.ssh"))
#guard !(Run.start host).can (.remove («at» "/"))
-- A file can be created again where one was removed, and the host's file
-- does not come back.
#guard ((Run.start host).run [.remove («at» "/etc/hosts"), .create («at» "/etc/hosts") .dir]).sees.get?
  («at» "/etc/hosts") = some .dir

def unsafely : Run := (Run.start host (isUnsafe := true)).run session

-- Under `--unsafe` the guest sees the same, and the host has changed.
#guard unsafely.sees.get? («at» "/etc/hosts") = some (.file "example.com")
#guard unsafely.host.get? («at» "/etc/hosts") = some (.file "example.com")
#guard unsafely.host.get? («at» "/home/you/.ssh/id_ed25519") = none

/-! # The intent, proved

## Intent 1: Filesystem access is copy-on-write

Precisely, in three parts. Whatever a guest does in a branch, the host's
files are the same afterwards. What it sees afterwards is what an
ordinary filesystem would show, had it done the same to what it saw at
the start, which for a fresh branch is the host. And under `--unsafe`,
what it does is done to the host.
-/

/-- `find?_filter_ne` says that leaving `p` out of a list does not change
what it has at another path. -/
theorem find?_filter_ne {α : Type} (d : List (Path × α)) {p q : Path} (h : q ≠ p) :
    (d.filter (·.1 ≠ p)).find? (·.1 == q) = d.find? (·.1 == q) := by
  induction d with
  | nil => rfl
  | cons e d ih =>
    by_cases he : e.1 = p
    · have hq : (e.1 == q) = false := by simpa [he] using fun e : p = q => h e.symm
      rw [List.filter_cons_of_neg (by simpa using he), ih]
      simp only [List.find?_cons, hq]
    · rw [List.filter_cons_of_pos (by simpa using he), List.find?_cons, List.find?_cons, ih]

/-- `Delta.get?_set` says what a delta says after `set`. -/
theorem Delta.get?_set (d : Delta) (p q : Path) (c : Change) :
    (d.set p c).get? q = if q = p then some c else d.get? q := by
  by_cases h : q = p
  · simp [Delta.get?, Delta.set, h]
  · have hpq : (p == q) = false := by simpa using fun e : p = q => h e.symm
    simp only [Delta.get?, Delta.set, List.find?_cons, hpq, h, ↓reduceIte]
    rw [find?_filter_ne d h]

/-- `puts_set` says which files a delta puts after `set`. -/
theorem puts_set (d : Delta) (p : Path) :
    (d.filter (·.1 ≠ p)).filterMap (fun e => e.2.node?.map (e.1, ·))
      = Tree.remove (d.filterMap fun e => e.2.node?.map (e.1, ·)) p := by
  induction d with
  | nil => rfl
  | cons e d ih =>
    by_cases he : e.1 = p
    · cases hn : e.2.node? <;> simp_all [Tree.remove]
    · cases hn : e.2.node? <;> simp_all [Tree.remove]

/-- `host_set` says which of the host's files a delta says nothing about
after `set`. -/
theorem host_set (host : Tree) (d : Delta) (p : Path) (c : Change) :
    (host.filter fun e => ((d.set p c).get? e.1).isNone)
      = Tree.remove (host.filter fun e => (d.get? e.1).isNone) p := by
  simp only [Tree.remove, List.filter_filter]
  apply List.filter_congr
  intro e _
  rw [Delta.get?_set]
  by_cases h : e.1 = p <;> simp [h]

/-- `merged_put` says a guest sees a file put in the delta, and the rest
as before. -/
theorem merged_put (host : Tree) (d : Delta) (p : Path) (n : Node) :
    merged host (d.set p (.put n)) = (merged host d).set p n := by
  rw [merged, host_set]
  simp only [Delta.set, List.filterMap_cons, puts_set d p]
  simp [merged, Tree.set, Tree.remove, List.filter_append, Change.node?]

/-- `merged_whiteout` says a guest sees nothing at a whiteout, and the
rest as before. -/
theorem merged_whiteout (host : Tree) (d : Delta) (p : Path) :
    merged host (d.set p .whiteout) = (merged host d).remove p := by
  rw [merged, host_set]
  simp only [Delta.set, List.filterMap_cons, puts_set d p]
  simp [merged, Tree.remove, List.filter_append, Change.node?]

/-- `merged_record` says an operation recorded in the delta shows the
guest what the operation does to the files it saw. -/
theorem merged_record (host : Tree) (d : Delta) (op : Op) :
    merged host (d.record op) = (merged host d).apply op := by
  cases op <;> simp [Delta.record, Tree.apply, merged_put, merged_whiteout]

/-- `merged_step` says the same of an operation that may be refused. -/
theorem merged_step (host : Tree) (d : Delta) (op : Op) :
    merged host (d.step host op) = (merged host d).step op := by
  simp only [Delta.step, Tree.step]
  split <;> simp [merged_record]

/-- `branch_stays` says a run in a branch stays in it. -/
theorem branch_stays (r : Run) (ops : List Op) (h : r.delta.isSome = true) :
    (r.run ops).delta.isSome = true := by
  induction ops generalizing r with
  | nil => exact h
  | cons op ops ih =>
    refine ih (r.step op) ?_
    cases hd : r.delta with
    | none => simp [hd] at h
    | some d => simp [Run.step, hd]

/-- `host_unchanged` says **whatever a guest does in a branch, the host's
files are the same afterwards.** -/
theorem host_unchanged (r : Run) (ops : List Op) (h : r.delta.isSome = true) :
    (r.run ops).host = r.host := by
  induction ops generalizing r with
  | nil => rfl
  | cons op ops ih =>
    cases hd : r.delta with
    | none => simp [hd] at h
    | some d =>
      have hs : r.step op = { r with delta := some (d.step r.host op) } := by simp [Run.step, hd]
      show ((r.step op).run ops).host = r.host
      rw [ih (r.step op) (by simp [hs]), hs]

/-- `sees_step` says the guest sees each operation as an ordinary
filesystem would show it, in a branch or not. -/
theorem sees_step (r : Run) (op : Op) : (r.step op).sees = r.sees.step op := by
  cases hd : r.delta with
  | none => simp [Run.step, Run.sees, hd]
  | some d => simp [Run.step, Run.sees, hd, merged_step]

/-- `sees_ordinary` says **what a guest sees afterwards is what an
ordinary filesystem would show**, had it done the same to the files it
saw at the start. -/
theorem sees_ordinary (r : Run) (ops : List Op) : (r.run ops).sees = r.sees.run ops := by
  induction ops generalizing r with
  | nil => rfl
  | cons op ops ih =>
    show ((r.step op).run ops).sees = (r.sees.step op).run ops
    rw [ih, sees_step]

/-- `fresh_sees_host` says **a fresh branch shows the host as it is.** -/
theorem fresh_sees_host (host : Tree) : (Run.start host).sees = host := by
  simp [Run.start, Run.sees, merged, Delta.empty, Delta.get?]

/-- `copy_on_write` says **a run in a fresh branch leaves the host as it
was, and shows the guest the host as its operations would have left
it.** -/
theorem copy_on_write (host : Tree) (ops : List Op) :
    ((Run.start host).run ops).host = host ∧ ((Run.start host).run ops).sees = host.run ops :=
  ⟨host_unchanged _ ops rfl, by rw [sees_ordinary, fresh_sees_host]⟩

/-- `unsafe_changes_host` says **under `--unsafe`, what the guest does is
done to the host.** -/
theorem unsafe_changes_host (host : Tree) (ops : List Op) :
    ((Run.start host (isUnsafe := true)).run ops).host = host.run ops := by
  suffices h : ∀ r : Run, r.delta = none → (r.run ops).host = r.host.run ops from h _ rfl
  induction ops with
  | nil => intro r _; rfl
  | cons op ops ih =>
    intro r hd
    have hs : r.step op = { r with host := r.host.step op } := by simp [Run.step, hd]
    show ((r.step op).run ops).host = (r.host.step op).run ops
    rw [ih (r.step op) (by simp [hs, hd]), hs]

end Chimera.Fs
