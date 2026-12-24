-- SPDX-License-Identifier: Apache-2.0
-- Apache License 2.0; see LICENSE.
-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
-- © Code 2020–2026 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- RigorFoundry — lake exe conformance: the answers of the models over small complete domains
import RigorFormal

open Rigor

/-- Every string here is plain ASCII without quotes, so none needs an escape. -/
def quoted (text : String) : String := "\"" ++ text ++ "\""

def array (items : List String) : String := "[" ++ ", ".intercalate items ++ "]"

def bit (value : Bool) : String := if value then "1" else "0"

/-! ## Conditions -/

abbrev Tree := Condition.Expr Bool Bool

/-- The reference `a` is tested for the value `true`, the reference `b` for being there. -/
def leaves : List (String × Tree) :=
  [(quoted "a", .leaf false id), (quoted "b", .leaf true fun _ => true)]

def negated (items : List (String × Tree)) : List (String × Tree) :=
  items.map fun (text, tree) => (array [quoted "not", text], .not tree)

def grouped (left right : List (String × Tree)) : List (String × Tree) :=
  left.flatMap fun (text, tree) =>
    (array [quoted "all", text], Condition.Expr.all [tree]) ::
    (array [quoted "any", text], Condition.Expr.any [tree]) ::
    right.flatMap fun (text', tree') =>
      [(array [quoted "all", text, text'], .all [tree, tree']),
       (array [quoted "any", text, text'], .any [tree, tree'])]

/-- Leaves and their negations, every group of up to two of them, and these with a further leaf. -/
def trees : List (String × Tree) :=
  let small := leaves ++ negated leaves
  let middle := grouped small small
  small ++ middle ++ negated middle ++ grouped middle leaves

def factNames : List (String × Condition.Fact Bool) :=
  [("true", .known true), ("false", .known false), ("absent", .absent), ("unknown", .unknown)]

def letter : Condition.Truth → String
  | .yes => "t"
  | .no => "f"
  | .unknown => "u"

/-- One letter for each fact about `a` and, below it, each fact about `b`. -/
def answers (tree : Tree) : String :=
  String.join <| factNames.flatMap fun (_, a) => factNames.map fun (_, b) =>
    letter (Condition.eval (fun reference => if reference then b else a) tree)

/-! ## Ledger -/

/-- A consumption of one or two of three UUIDs, or a recovery. -/
inductive Operation where
  | consume (permit : String) (use : Option String)
  | recover

def names : List String := ["x", "y", "z"]

def consumptions : List Operation :=
  names.flatMap fun permit =>
    .consume permit none :: names.map fun use => .consume permit (some use)

def Operation.text : Operation → String
  | .consume permit use => permit ++ use.getD ""
  | .recover => "recover"

/-- Every pair of operations, and every two consumptions with a recovery between them. -/
def runs : List (List Operation) :=
  let all := consumptions ++ [.recover]
  (all.flatMap fun first => all.map fun second => [first, second]) ++
    consumptions.flatMap fun first => consumptions.map fun second => [first, .recover, second]

/-- One bit for each operation: 1 when it was accepted. A refused one leaves the ledger alone. -/
def outcome (run : List Operation) : String :=
  let step := fun (state : List (Ledger.Row String Unit) × String) (operation : Operation) =>
    match operation with
    | .recover => (Ledger.recover state.1 (), state.2 ++ "1")
    | .consume permit use =>
      match Ledger.consume state.1 permit use () with
      | some next => (next, state.2 ++ "1")
      | none => (state.1, state.2 ++ "0")
  (run.foldl step ([], "")).2

/-! ## Quorum -/

/-- `0` is the assessor, `1` to `3` are other names; `a` to `c` are trusted keys. -/
def pairs : List (String × String) :=
  ["0", "1", "2", "3"].flatMap fun name => ["a", "b", "c"].map fun key => (name, key)

def subsets : List A → List (List A)
  | [] => [[]]
  | first :: rest => subsets rest ++ (subsets rest).map (first :: ·)

/-- Every set of up to four of the twelve reviews. -/
def panels : List (List (String × String)) := (subsets pairs).filter (·.length ≤ 4)

/-- One bit for each number of reviewers that a contract may require: one, two and three. -/
def verdicts (panel : List (String × String)) : String :=
  String.join <| [1, 2, 3].map fun required => bit (Quorum.accepts id required "0" panel)

def main : IO Unit := do
  IO.println "{"
  IO.println s!"  \"schema\": \"rigor-lean-conformance.v1\","
  IO.println s!"  \"facts\": {array (factNames.map (quoted ·.1))},"
  IO.println "  \"conditions\": ["
  IO.println <| ",\n".intercalate <| trees.map fun (text, tree) =>
    s!"    [{text}, {quoted (answers tree)}]"
  IO.println "  ],"
  IO.println "  \"ledger\": ["
  IO.println <| ",\n".intercalate <| runs.map fun run =>
    s!"    [{array (run.map (quoted ·.text))}, {quoted (outcome run)}]"
  IO.println "  ],"
  IO.println "  \"quorum\": ["
  IO.println <| ",\n".intercalate <| panels.map fun panel =>
    s!"    [{array (panel.map fun (name, key) => quoted (name ++ key))}, {quoted (verdicts panel)}]"
  IO.println "  ]"
  IO.println "}"
