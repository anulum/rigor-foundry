-- SPDX-License-Identifier: Apache-2.0
-- Apache License 2.0; see LICENSE.
-- © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
-- © Code 2020–2027 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- RigorFoundry — the append-only ledger of consumed permits

/-!
The model follows `src/rigor_foundry/permit_consumption_ledger_v2.py` and
`_permit_ledger_records_v2.py`. `I` stands for UUIDs, `D` for the digests in a record and `H` for
the heads of the hash chain. Files, locks, ownership and signatures are outside the model.
-/

namespace Rigor.Ledger

/-- A complete row of the ledger. A recovery row names no UUID. -/
inductive Row (I D : Type) where
  /-- A permit was used, with or without the UUID of its use. -/
  | consumed (permit : I) (use : Option I) (digest : D)
  /-- An incomplete last row was taken away. -/
  | recovered (tail : D)
  deriving DecidableEq

/-- The UUIDs that one consumption uses up. -/
def spent (permit : I) (use : Option I) : List I := permit :: use.toList

/-- The UUIDs that one row has used up. -/
def Row.ids : Row I D → List I
  | .consumed permit use _ => spent permit use
  | .recovered _ => []

/-- Every UUID that a ledger has used up. -/
def ids : List (Row I D) → List I
  | [] => []
  | row :: rest => row.ids ++ ids rest

/-- `consume`, of the ledger and of an admission lease: refuse a UUID that was used before, in
either field, or append one row. -/
def consume [DecidableEq I] (ledger : List (Row I D)) (permit : I) (use : Option I) (digest : D) :
    Option (List (Row I D)) :=
  if use = some permit ∨ permit ∈ ids ledger ∨ (∃ u ∈ use, u ∈ ids ledger) then none
  else some (ledger ++ [.consumed permit use digest])

/-- `recover_torn_tail`: every complete row stays and one row records the recovery. -/
def recover (ledger : List (Row I D)) (tail : D) : List (Row I D) := ledger ++ [.recovered tail]

/-- The ledgers that the two operations can make out of a given one. -/
inductive Reaches [DecidableEq I] (start : List (Row I D)) : List (Row I D) → Prop where
  /-- The ledger itself. -/
  | refl : Reaches start start
  /-- One more consumption that was accepted. -/
  | consume {ledger next permit use digest} : Reaches start ledger →
      consume ledger permit use digest = some next → Reaches start next
  /-- One more recovery. -/
  | recover {ledger} (tail) : Reaches start ledger → Reaches start (recover ledger tail)

theorem ids_append (a b : List (Row I D)) : ids (a ++ b) = ids a ++ ids b := by
  induction a with
  | nil => rfl
  | cons row rest ih => simp [ids, ih]

theorem consume_eq_some [DecidableEq I] {ledger next : List (Row I D)} {permit use digest}
    (h : consume ledger permit use digest = some next) :
    next = ledger ++ [.consumed permit use digest] ∧ use ≠ some permit ∧ permit ∉ ids ledger ∧
      ∀ u ∈ use, u ∉ ids ledger := by
  unfold consume at h
  split at h
  · exact absurd h (by simp)
  · rename_i free
    simp only [not_or, not_exists, not_and] at free
    exact ⟨(Option.some.inj h).symm, free.1, free.2.1, free.2.2⟩

/-- No operation changes or removes a complete row. -/
theorem history_stays [DecidableEq I] {start ledger : List (Row I D)} (h : Reaches start ledger) :
    start <+: ledger := by
  induction h with
  | refl => exact List.prefix_refl _
  | consume _ step ih =>
    rw [(consume_eq_some step).1]
    exact ih.trans (List.prefix_append _ _)
  | recover tail _ ih => exact ih.trans (List.prefix_append _ _)

/-- A recovery is never silent: it adds one row, and that row names what was taken away. -/
theorem recovery_is_recorded (ledger : List (Row I D)) (tail : D) :
    (recover ledger tail).length = ledger.length + 1 ∧ .recovered tail ∈ recover ledger tail := by
  simp [recover]

/-- In a ledger that began empty no UUID stands twice, whichever field it stands in. -/
theorem every_id_is_spent_once [DecidableEq I] {ledger : List (Row I D)} (h : Reaches [] ledger) :
    (ids ledger).Nodup := by
  induction h with
  | refl => simp [ids]
  | consume _ step ih =>
    obtain ⟨rfl, apart, fresh, freshUse⟩ := consume_eq_some step
    rename_i permit use digest _
    rw [ids_append]
    refine List.nodup_append.mpr ⟨ih, ?_, ?_⟩
    · cases use with
      | none => simp [ids, Row.ids, spent]
      | some u =>
        have : permit ≠ u := fun e => apart (by rw [e])
        simp [ids, Row.ids, spent, this]
    · intro a ha b hb e
      subst e
      cases use with
      | none =>
        have : a = permit := by simpa [ids, Row.ids, spent] using hb
        exact fresh (this ▸ ha)
      | some u =>
        have : a = permit ∨ a = u := by simpa [ids, Row.ids, spent] using hb
        rcases this with e | e
        · exact fresh (e ▸ ha)
        · exact freshUse u rfl (e ▸ ha)
  | recover tail _ ih => simpa [recover, ids_append, ids, Row.ids] using ih

/-- A UUID that one consumption used up is refused in every later one, in either field. -/
theorem replay_is_refused [DecidableEq I] {ledger next later : List (Row I D)} {permit use digest}
    (first : consume ledger permit use digest = some next) (after : Reaches next later)
    {permit' : I} {use' : Option I} (digest' : D) {id : I} (old : id ∈ spent permit use)
    (again : id ∈ spent permit' use') : consume later permit' use' digest' = none := by
  have here : id ∈ ids next := by
    rw [(consume_eq_some first).1, ids_append]
    exact List.mem_append_right _ (by simpa [ids, Row.ids] using old)
  have there : id ∈ ids later := by
    obtain ⟨more, rfl⟩ := history_stays after
    rw [ids_append]
    exact List.mem_append_left _ here
  unfold consume
  rw [ite_eq_left]
  rcases List.mem_cons.mp again with e | m
  · exact .inr (.inl (e ▸ there))
  · exact .inr (.inr ⟨id, by simpa using m, there⟩)

/-- The head after the rows of a ledger: each head covers the one before it. -/
def head (hash : H → Row I D → H) (initial : H) (ledger : List (Row I D)) : H :=
  ledger.foldl hash initial

/-- An anchor is a number of rows and the head after them. -/
def Holds (hash : H → Row I D → H) (initial : H) (ledger : List (Row I D)) (count : Nat) (h : H) :
    Prop := count ≤ ledger.length ∧ head hash initial (ledger.take count) = h

/-- An anchor of a ledger holds for every ledger that grows out of it. -/
theorem anchor_stays [DecidableEq I] {hash : H → Row I D → H} {initial : H}
    {ledger later : List (Row I D)} {count : Nat} {h : H} (grown : Reaches ledger later)
    (anchor : Holds hash initial ledger count h) : Holds hash initial later count h := by
  obtain ⟨more, rfl⟩ := history_stays grown
  refine ⟨by simp; exact Nat.le_add_right_of_le anchor.1, ?_⟩
  rw [List.take_append_of_le_length anchor.1]
  exact anchor.2

/-- Two different inputs of the hash function with the same result. -/
def Collision (hash : H → Row I D → H) : Prop :=
  ∃ h r h' r', (h, r) ≠ (h', r') ∧ hash h r = hash h' r'

theorem same_head (hash : H → Row I D → H) (initial : H) :
    ∀ (n : Nat) (a b : List (Row I D)), a.length = n → b.length = n →
      head hash initial a = head hash initial b → a = b ∨ Collision hash
  | 0, a, b, ha, hb, _ =>
      .inl (by rw [List.length_eq_zero_iff.mp ha, List.length_eq_zero_iff.mp hb])
  | n + 1, a, b, ha, hb, h => by
      have na : a ≠ [] := by intro e; simp [e] at ha
      have nb : b ≠ [] := by intro e; simp [e] at hb
      have ea := (List.dropLast_concat_getLast na).symm
      have eb := (List.dropLast_concat_getLast nb).symm
      rw [ea, eb] at h
      simp only [head, List.foldl_append, List.foldl_cons, List.foldl_nil] at h
      by_cases same : (head hash initial a.dropLast, a.getLast na)
          = (head hash initial b.dropLast, b.getLast nb)
      · have hh := congrArg Prod.fst same
        have hr := congrArg Prod.snd same
        rcases same_head hash initial n a.dropLast b.dropLast (by simp [ha]) (by simp [hb]) hh with
          e | c
        · exact .inl (by rw [ea, eb, e]; exact congrArg _ (congrArg (fun r => [r]) hr))
        · exact .inr c
      · exact .inr ⟨_, _, _, _, same, h⟩

/-- An anchor selects one history: two ledgers that both satisfy it begin with the same rows, or
the hash function has a collision. -/
theorem anchor_selects_one_history {hash : H → Row I D → H} {initial : H}
    {a b : List (Row I D)} {count : Nat} {h : H} (ha : Holds hash initial a count h)
    (hb : Holds hash initial b count h) : a.take count = b.take count ∨ Collision hash :=
  same_head hash initial count _ _ (List.length_take_of_le ha.1) (List.length_take_of_le hb.1)
    (ha.2.trans hb.2.symm)

/-! ## Examples -/

private def used : List (Row String Nat) := [.consumed "x" (some "y") 1]

#guard consume [] "x" (some "y") 1 = some used
#guard consume [] "x" (some "x") 1 = none
#guard consume used "x" none 2 = none
#guard consume used "y" none 2 = none
#guard consume used "z" (some "y") 2 = none
#guard consume (recover used 7) "x" none 2 = none
#guard recover used 7 = used ++ [.recovered 7]
#guard consume used "z" none 2 = some (used ++ [.consumed "z" none 2])

end Rigor.Ledger
