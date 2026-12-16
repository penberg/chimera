import Chimera

/-!
# Oracle

Answers for the specs, a line for each line it reads, so that `difftest`
can ask the code the same and compare. A line is a question about a run.
Its first word says so, and the rest are `key=value` fields.

Paths are written with slashes, and lists with commas.

**A run.** Which of these operations can the guest do, on this host, in a
branch or `unsafe`, and what do the guest and the host have at the end? A
file is its kind, its path, and its contents or target. An operation is
`create` with a file, `write` with a path and contents, or `remove` with
a path.

    run unsafe=0 host=d:/a,f:/a/x:hello ops=write:/a/x:data,remove:/a,create:l:/b:/a/x
    ok no ok ; d:/,d:/a,f:/a/x:data,l:/b:/a/x ; d:/,d:/a,f:/a/x:hello

The answer is whether each operation was done, the files the guest sees,
and the files of the host, both in order.
-/

open Chimera.Fs

/-- `items` is the items of a list written with `sep` between them. -/
def items (written : String) (sep : String) : List String :=
  (written.splitOn sep).filter (· ≠ "")

/-- `field?` is the value of the field `key`. -/
def field? (words : List String) (key : String) : Option String :=
  words.findSome? fun w => if w.startsWith (key ++ "=") then some (w.drop (key.length + 1)).toString else none

/-- `file?` is a file, written as its kind, its path, and its contents
or target. -/
def file? : List String → Option (Path × Node)
  | ["d", p] => some («at» p, .dir)
  | ["f", p, content] => some («at» p, .file content)
  | ["l", p, target] => some («at» p, .link target)
  | _ => none

/-- `op?` is an operation. -/
def op? (w : String) : Option Op :=
  match w.splitOn ":" with
  | "create" :: kind :: p :: rest => (file? (kind :: p :: rest)).map fun f => .create f.1 f.2
  | ["write", p, content] => some (.write («at» p) content)
  | ["remove", p] => some (.remove («at» p))
  | _ => none

/-- `entry` is how a file of a tree is written. -/
def entry : Path × Node → String
  | (p, .dir) => s!"d:/{"/".intercalate p}"
  | (p, .file content) => s!"f:/{"/".intercalate p}:{content}"
  | (p, .link target) => s!"l:/{"/".intercalate p}:{target}"

/-- `listing` is how a tree is written: its files, in order. -/
def listing (t : Tree) : String :=
  ",".intercalate ((t.map entry).mergeSort fun a b => !(b < a))

/-- `run?` answers a question about a run. -/
def run? (words : List String) : Option String := do
  let isUnsafe := (← field? words "unsafe") == "1"
  let host ← (items (← field? words "host") ",").mapM fun w => file? (w.splitOn ":")
  let ops ← (items (← field? words "ops") ",").mapM op?
  let mut r := Run.start (.of host) isUnsafe
  let mut answers : Array String := #[]
  for op in ops do
    answers := answers.push (if r.can op then "ok" else "no")
    r := r.step op
  return s!"{" ".intercalate answers.toList} ; {listing r.sees} ; {listing r.host}"

/-- `answer?` is the answer to a question. -/
def answer? (line : String) : Option String :=
  match line.splitOn " " with
  | "run" :: words => run? words
  | _ => none

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    match answer? line.trimAscii.toString with
    | some answer => stdout.putStrLn answer
    | none => throw <| IO.userError s!"not a question: {line}"
