-- SPDX-License-Identifier: Apache-2.0
-- Apache License 2.0; see LICENSE.
-- © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
-- © Code 2020–2027 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- RigorFoundry — the count of independent reviewers

/-!
The model follows `validate_original_reviewers` in
`src/rigor_foundry/assessment_evidence_validation.py`. A review is a name and the identifier of
the trusted key whose signature was verified; the verification itself is outside the model.
-/

namespace Rigor.Quorum

/-- The number of different values in a list, as `len(set(values))`. -/
def distinct [DecidableEq A] : List A → Nat
  | [] => 0
  | a :: rest => if a ∈ rest then distinct rest else distinct rest + 1

/-- The reviews that count: nobody reviews an assessment of their own. -/
def counted [DecidableEq N] (assessor : N) (reviews : List (N × K)) : List (N × K) :=
  reviews.filter (·.1 ≠ assessor)

/-- `validate_original_reviewers` accepts: enough names, key identifiers and public keys. -/
def accepts [DecidableEq N] [DecidableEq K] [DecidableEq P] (publicKey : K → P) (required : Nat)
    (assessor : N) (reviews : List (N × K)) : Bool :=
  let valid := counted assessor reviews
  required ≤ distinct (valid.map (·.2)) && required ≤ distinct (valid.map (·.1)) &&
    required ≤ distinct (valid.map fun review => publicKey review.2)

/-- A list without one value. -/
def without [DecidableEq A] (a : A) : List A → List A
  | [] => []
  | b :: rest => if b = a then without a rest else b :: without a rest

theorem mem_without [DecidableEq A] {a x : A} :
    ∀ {bs : List A}, x ∈ without a bs ↔ x ∈ bs ∧ x ≠ a
  | [] => by simp [without]
  | b :: rest => by
      have ih := mem_without (a := a) (x := x) (bs := rest)
      by_cases e : b = a
      · simp only [without, e, ite_true, ih, List.mem_cons]
        exact ⟨fun h => ⟨.inr h.1, h.2⟩, fun h => ⟨h.1.resolve_left h.2, h.2⟩⟩
      · simp only [without, e, ite_false, List.mem_cons, ih]
        constructor
        · rintro (rfl | h)
          · exact ⟨.inl rfl, e⟩
          · exact ⟨.inr h.1, h.2⟩
        · rintro ⟨rfl | h, other⟩
          · exact .inl rfl
          · exact .inr ⟨h, other⟩

theorem without_absent [DecidableEq A] {a : A} : ∀ {bs : List A}, a ∉ bs → without a bs = bs
  | [], _ => rfl
  | b :: rest, h => by
      have e : b ≠ a := fun e => h (e ▸ List.mem_cons_self)
      simp [without, e, without_absent fun m => h (List.mem_cons_of_mem _ m)]

theorem distinct_without [DecidableEq A] {a : A} :
    ∀ {bs : List A}, a ∈ bs → distinct (without a bs) + 1 = distinct bs
  | [], h => absurd h (by simp)
  | b :: rest, h => by
      by_cases e : b = a
      · subst e
        by_cases more : b ∈ rest
        · simp only [without, distinct, more, ite_true, distinct_without more]
        · simp only [without, distinct, more, ite_true, ite_false, without_absent more]
      · have inRest : a ∈ rest := (List.mem_cons.mp h).resolve_left fun e' => e e'.symm
        have ih := distinct_without inRest
        by_cases more : b ∈ rest
        · have : b ∈ without a rest := mem_without.mpr ⟨more, e⟩
          simp only [without, distinct, e, more, this, ite_true, ite_false, ih]
        · have : b ∉ without a rest := fun m => more (mem_without.mp m).1
          simp only [without, distinct, e, more, this, ite_false, ih]

/-- A list that holds every value of another one has at least as many different values. -/
theorem distinct_mono [DecidableEq A] :
    ∀ {as bs : List A}, (∀ a ∈ as, a ∈ bs) → distinct as ≤ distinct bs
  | [], _, _ => by simp [distinct]
  | a :: as, bs, sub => by
      by_cases ha : a ∈ as
      · simp only [distinct, ha, ite_true]
        exact distinct_mono fun x m => sub x (List.mem_cons_of_mem _ m)
      · simp only [distinct, ha, ite_false]
        have rest : distinct as ≤ distinct (without a bs) := distinct_mono fun x m =>
          mem_without.mpr ⟨sub x (List.mem_cons_of_mem _ m), fun e => ha (e ▸ m)⟩
        have one := distinct_without (sub a List.mem_cons_self)
        omega

/-- Values that stay apart under `f` are as many after `f` as before it. -/
theorem distinct_map [DecidableEq A] [DecidableEq B] (f : A → B) :
    ∀ as : List A, (∀ a ∈ as, ∀ b ∈ as, f a = f b → a = b) → distinct (as.map f) = distinct as
  | [], _ => rfl
  | a :: as, apart => by
      have ih := distinct_map f as fun x m y m' =>
        apart x (List.mem_cons_of_mem _ m) y (List.mem_cons_of_mem _ m')
      by_cases ha : a ∈ as
      · have : f a ∈ as.map f := List.mem_map_of_mem ha
        simp [distinct, ha, this, ih]
      · have : f a ∉ as.map f := by
          intro m
          obtain ⟨b, mb, e⟩ := List.mem_map.mp m
          exact ha (apart b (List.mem_cons_of_mem _ mb) a List.mem_cons_self e ▸ mb)
        simp only [List.map_cons, distinct, ha, this, ite_false, ih]

/-- Where every trusted key was enrolled for another person, an accepted assessment was signed by
at least the required number of people. The names in the reviews need not be true. -/
theorem enough_people [DecidableEq N] [DecidableEq K] [DecidableEq P] [DecidableEq Q]
    {publicKey : K → P} {required : Nat} {assessor : N} {reviews : List (N × K)}
    (holder : K → Q) (enrolled : ∀ a b, holder a = holder b → a = b)
    (accepted : accepts publicKey required assessor reviews = true) :
    required ≤ distinct ((counted assessor reviews).map fun review => holder review.2) := by
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq] at accepted
  have same := distinct_map holder ((counted assessor reviews).map (·.2))
    fun a _ b _ => enrolled a b
  rw [List.map_map] at same
  exact same ▸ accepted.1.1

/-- Reviews that carry the assessor's name change nothing. -/
theorem own_reviews_do_not_count [DecidableEq N] [DecidableEq K] [DecidableEq P]
    (publicKey : K → P) (required : Nat) (assessor : N) (reviews own : List (N × K))
    (self : ∀ review ∈ own, review.1 = assessor) :
    accepts publicKey required assessor (own ++ reviews) =
      accepts publicKey required assessor reviews := by
  have same : counted assessor (own ++ reviews) = counted assessor reviews := by
    have none : own.filter (·.1 ≠ assessor) = [] :=
      List.filter_eq_nil_iff.mpr fun review m => by simp [self review m]
    unfold counted
    rw [List.filter_append, none, List.nil_append]
  simp only [accepts, same]

/-- One key is one reviewer, whatever names it signs. -/
theorem one_key_is_one_reviewer [DecidableEq N] [DecidableEq K] [DecidableEq P]
    (publicKey : K → P) (assessor : N) (reviews : List (N × K)) (key : K)
    (only : ∀ review ∈ reviews, review.2 = key) {required : Nat} (several : 2 ≤ required) :
    accepts publicKey required assessor reviews = false := by
  have few : distinct ((counted assessor reviews).map (·.2)) ≤ 1 := by
    have := distinct_mono (as := (counted assessor reviews).map (·.2)) (bs := [key])
      fun k m => by
        obtain ⟨review, mr, e⟩ := List.mem_map.mp m
        simp [← e, only review (List.mem_filter.mp mr).1]
    simpa [distinct] using this
  have : ¬ required ≤ distinct ((counted assessor reviews).map (·.2)) := by omega
  simp [accepts, this]

theorem counted_mono [DecidableEq N] [DecidableEq A] {assessor : N} {reviews more : List (N × K)}
    (sub : ∀ review ∈ reviews, review ∈ more) (f : N × K → A) :
    distinct ((counted assessor reviews).map f) ≤ distinct ((counted assessor more).map f) :=
  distinct_mono fun a m => by
    obtain ⟨review, mr, e⟩ := List.mem_map.mp m
    have := List.mem_filter.mp mr
    exact List.mem_map.mpr ⟨review, List.mem_filter.mpr ⟨sub review this.1, this.2⟩, e⟩

/-- A further review never takes an acceptance away. -/
theorem more_reviews_keep_acceptance [DecidableEq N] [DecidableEq K] [DecidableEq P]
    {publicKey : K → P} {required : Nat} {assessor : N} {reviews more : List (N × K)}
    (sub : ∀ review ∈ reviews, review ∈ more)
    (accepted : accepts publicKey required assessor reviews = true) :
    accepts publicKey required assessor more = true := by
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq] at accepted ⊢
  exact ⟨⟨Nat.le_trans accepted.1.1 (counted_mono sub _),
    Nat.le_trans accepted.1.2 (counted_mono sub _)⟩,
    Nat.le_trans accepted.2 (counted_mono sub _)⟩

/-! ## Examples

An assessment of `"me"` that needs two reviewers; a key is its own public key. -/

#guard accepts id 2 "me" [("ann", 1), ("bob", 2)]
#guard !accepts id 2 "me" [("ann", 1), ("me", 2)]
#guard !accepts id 2 "me" [("ann", 1), ("bob", 1)]
#guard !accepts id 2 "me" [("ann", 1), ("ann", 2)]
#guard !accepts (fun _ => 0) 2 "me" [("ann", 1), ("bob", 2)]

end Rigor.Quorum
