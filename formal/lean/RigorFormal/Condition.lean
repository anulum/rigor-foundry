-- SPDX-License-Identifier: Apache-2.0
-- Apache License 2.0; see LICENSE.
-- © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
-- © Code 2020–2027 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- RigorFoundry — conditions over known, absent and unknown facts

/-!
The model follows `src/rigor_foundry/condition_evaluation.py` statement by statement.
`R` stands for the references of a condition and `V` for the values of known facts.
-/

namespace Rigor.Condition

/-- `ConditionTruth`. -/
inductive Truth where
  /-- The condition holds. -/
  | yes
  /-- The condition does not hold. -/
  | no
  /-- The known facts do not decide it. -/
  | unknown
  deriving DecidableEq, Repr

/-- `ConditionFact`: a reference that no fact names is unknown as well. -/
inductive Fact (V : Type) where
  /-- Somebody read the fact, and this is its value. -/
  | known (value : V)
  /-- Somebody looked and there is no such fact. -/
  | absent
  /-- Nobody looked, or the answer is not certain. -/
  | unknown

/-- `ConditionExpression`: a leaf holds its reference and its test of a known value. -/
inductive Expr (R V : Type) where
  /-- One fact and what its value has to satisfy. -/
  | leaf (reference : R) (test : V → Bool)
  /-- The opposite of a condition. -/
  | not (child : Expr R V)
  /-- Every one of the conditions. -/
  | all (children : List (Expr R V))
  /-- At least one of the conditions. -/
  | any (children : List (Expr R V))

/-- The truth of a test that had a value. -/
def ofBool : Bool → Truth
  | true => .yes
  | false => .no

/-- The table of `not`. -/
def Truth.neg : Truth → Truth
  | .yes => .no
  | .no => .yes
  | .unknown => .unknown

/-- `all`: a single `false` decides, then a single `unknown` leaves it open. -/
def allOf (results : List Truth) : Truth :=
  if .no ∈ results then .no else if .unknown ∈ results then .unknown else .yes

/-- `any`: a single `true` decides, then a single `unknown` leaves it open. -/
def anyOf (results : List Truth) : Truth :=
  if .yes ∈ results then .yes else if .unknown ∈ results then .unknown else .no

/-- The truth of a leaf: an absent fact satisfies no test, an unknown one leaves it open. -/
def leafTruth (test : V → Bool) : Fact V → Truth
  | .known value => ofBool (test value)
  | .absent => .no
  | .unknown => .unknown

mutual
/-- `evaluate_condition_state` on a valid condition and valid facts. -/
def eval (facts : R → Fact V) : Expr R V → Truth
  | .leaf reference test => leafTruth test (facts reference)
  | .not child => (eval facts child).neg
  | .all children => allOf (evalEach facts children)
  | .any children => anyOf (evalEach facts children)

/-- The truth of each condition of a list. -/
def evalEach (facts : R → Fact V) : List (Expr R V) → List Truth
  | [] => []
  | child :: rest => eval facts child :: evalEach facts rest
end

mutual
/-- Every reference of a condition. -/
def refs : Expr R V → List R
  | .leaf reference _ => [reference]
  | .not child => refs child
  | .all children => refsEach children
  | .any children => refsEach children

/-- Every reference of a list of conditions. -/
def refsEach : List (Expr R V) → List R
  | [] => []
  | child :: rest => refs child ++ refsEach rest
end

mutual
/-- `ConditionExpression.evaluate`, the older Boolean evaluation of a complete context. -/
def evalBool (context : R → Option V) : Expr R V → Bool
  | .leaf reference test => (context reference).any test
  | .not child => !evalBool context child
  | .all children => evalBoolEach context children |>.all id
  | .any children => evalBoolEach context children |>.any id

/-- The older evaluation of each condition of a list. -/
def evalBoolEach (context : R → Option V) : List (Expr R V) → List Bool
  | [] => []
  | child :: rest => evalBool context child :: evalBoolEach context rest
end

/-- `b` says at least as much as `a`: whatever `a` decides, `b` decides the same way. -/
def Truth.Extends (a b : Truth) : Prop := a = .unknown ∨ a = b

/-- `g` knows at least as much as `f`: only unknown facts may differ. -/
def Learns (f g : R → Fact V) : Prop := ∀ r, f r = .unknown ∨ f r = g r

/-- Two lists of results of the same length, extended place by place. -/
inductive ExtendsEach : List Truth → List Truth → Prop where
  /-- Two empty lists. -/
  | nil : ExtendsEach [] []
  /-- One more result on each side. -/
  | cons {a b as bs} : a.Extends b → ExtendsEach as bs → ExtendsEach (a :: as) (b :: bs)

theorem extends_mem {as bs : List Truth} (h : ExtendsEach as bs) :
    ∀ t, t ∈ as → t ≠ .unknown → t ∈ bs := by
  induction h with
  | nil => intro t ht; exact absurd ht (by simp)
  | cons hab _ ih =>
    intro t ht known
    rcases List.mem_cons.mp ht with rfl | ht
    · rcases hab with h | h
      · exact absurd h known
      · exact h ▸ List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih t ht known)

theorem extends_mem_back {as bs : List Truth} (h : ExtendsEach as bs) (closed : .unknown ∉ as) :
    ∀ t, t ∈ bs → t ∈ as := by
  induction h with
  | nil => intro t ht; exact ht
  | cons hab _ ih =>
    intro t ht
    have ha : _ ≠ Truth.unknown := fun e => closed (e ▸ List.mem_cons_self)
    rcases hab with h | h
    · exact absurd h ha
    · rcases List.mem_cons.mp ht with rfl | ht
      · exact h ▸ List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih (fun m => closed (List.mem_cons_of_mem _ m)) t ht)

theorem neg_extends {a b : Truth} (h : a.Extends b) : a.neg.Extends b.neg := by
  rcases h with h | h <;> subst h
  · exact .inl rfl
  · exact .inr rfl

theorem allOf_extends {as bs : List Truth} (h : ExtendsEach as bs) :
    (allOf as).Extends (allOf bs) := by
  unfold allOf Truth.Extends
  by_cases hn : Truth.no ∈ as
  · have := extends_mem h _ hn (by simp)
    simp [hn, this]
  · by_cases hu : Truth.unknown ∈ as
    · simp [hn, hu]
    · have back := extends_mem_back h hu
      have h1 : Truth.no ∉ bs := fun m => hn (back _ m)
      have h2 : Truth.unknown ∉ bs := fun m => hu (back _ m)
      simp [hn, hu, h1, h2]

theorem anyOf_extends {as bs : List Truth} (h : ExtendsEach as bs) :
    (anyOf as).Extends (anyOf bs) := by
  unfold anyOf Truth.Extends
  by_cases hn : Truth.yes ∈ as
  · have := extends_mem h _ hn (by simp)
    simp [hn, this]
  · by_cases hu : Truth.unknown ∈ as
    · simp [hn, hu]
    · have back := extends_mem_back h hu
      have h1 : Truth.yes ∉ bs := fun m => hn (back _ m)
      have h2 : Truth.unknown ∉ bs := fun m => hu (back _ m)
      simp [hn, hu, h1, h2]

mutual
theorem eval_extends {f g : R → Fact V} (h : Learns f g) :
    ∀ e : Expr R V, (eval f e).Extends (eval g e)
  | .leaf r test => by
      rcases h r with e | e
      · exact .inl (by simp [eval, e, leafTruth])
      · exact .inr (by simp [eval, e])
  | .not child => by
      simpa [eval] using neg_extends (eval_extends h child)
  | .all children => by
      simpa [eval] using allOf_extends (evalEach_extends h children)
  | .any children => by
      simpa [eval] using anyOf_extends (evalEach_extends h children)

theorem evalEach_extends {f g : R → Fact V} (h : Learns f g) :
    ∀ es : List (Expr R V), ExtendsEach (evalEach f es) (evalEach g es)
  | [] => by simpa [evalEach] using ExtendsEach.nil
  | child :: rest => by
      simpa [evalEach] using ExtendsEach.cons (eval_extends h child) (evalEach_extends h rest)
end

/-- A decision that was reached while facts were unknown stays when they become known. -/
theorem decision_stays {f g : R → Fact V} {e : Expr R V} (h : Learns f g)
    (decided : eval f e ≠ .unknown) : eval g e = eval f e := by
  rcases eval_extends h e with u | same
  · exact absurd u decided
  · exact same.symm

mutual
theorem eval_decides {f : R → Fact V} :
    ∀ e : Expr R V, (∀ r ∈ refs e, f r ≠ .unknown) → eval f e ≠ .unknown
  | .leaf r test, h => by
      have hr := h r (by simp [refs])
      cases hf : f r with
      | known v => cases ht : test v <;> simp [eval, hf, leafTruth, ht, ofBool]
      | absent => simp [eval, hf, leafTruth]
      | unknown => exact absurd hf hr
  | .not child, h => by
      have hc := eval_decides child (by simpa [refs] using h)
      cases he : eval f child <;> simp_all [eval, Truth.neg]
  | .all children, h => by
      have hc := evalEach_decides children (by simpa [refs] using h)
      simp only [eval, allOf, hc]
      split <;> simp
  | .any children, h => by
      have hc := evalEach_decides children (by simpa [refs] using h)
      simp only [eval, anyOf, hc]
      split <;> simp

theorem evalEach_decides {f : R → Fact V} :
    ∀ es : List (Expr R V), (∀ r ∈ refsEach es, f r ≠ .unknown) → .unknown ∉ evalEach f es
  | [], _ => by simp [evalEach]
  | child :: rest, h => by
      have h1 := eval_decides child (fun r m => h r (by simp [refsEach, m]))
      have h2 := evalEach_decides rest (fun r m => h r (by simp [refsEach, m]))
      simp only [evalEach, List.mem_cons, not_or]
      exact ⟨fun e => h1 e.symm, h2⟩
end

/-- Only an unknown fact that the condition names can leave its answer open. -/
theorem unknown_needs_an_unknown_fact {f : R → Fact V} {e : Expr R V}
    (h : eval f e = .unknown) : ∃ r ∈ refs e, f r = .unknown :=
  Classical.byContradiction fun none =>
    eval_decides e (fun r m u => none ⟨r, m, u⟩) h

/-- The facts of a complete context: a missing value is an observed absence. -/
def factsOf (context : R → Option V) (r : R) : Fact V :=
  match context r with
  | some value => .known value
  | none => .absent

mutual
/-- With complete facts the answer is the one of the older Boolean evaluation. -/
theorem complete_facts_agree (context : R → Option V) :
    ∀ e : Expr R V, eval (factsOf context) e = ofBool (evalBool context e)
  | .leaf r test => by
      cases h : context r <;> simp [eval, evalBool, factsOf, h, leafTruth, ofBool]
  | .not child => by
      simp only [eval, evalBool, complete_facts_agree context child]
      cases evalBool context child <;> rfl
  | .all children => by
      simp only [eval, evalBool, complete_facts_agree_each context children]
      generalize evalBoolEach context children = bs
      induction bs with
      | nil => rfl
      | cons b bs ih =>
        cases b
        · simp [allOf, ofBool]
        · simpa [allOf, ofBool] using ih
  | .any children => by
      simp only [eval, evalBool, complete_facts_agree_each context children]
      generalize evalBoolEach context children = bs
      induction bs with
      | nil => rfl
      | cons b bs ih =>
        cases b
        · simpa [anyOf, ofBool] using ih
        · simp [anyOf, ofBool]

theorem complete_facts_agree_each (context : R → Option V) :
    ∀ es : List (Expr R V), evalEach (factsOf context) es = (evalBoolEach context es).map ofBool
  | [] => rfl
  | child :: rest => by
      simp only [evalEach, evalBoolEach, List.map_cons, complete_facts_agree context child,
        complete_facts_agree_each context rest]
end

/-! ## Examples

`a` is known to be true, `b` is absent and `c` is unknown. -/

private def facts : Char → Fact Bool
  | 'a' => .known true
  | 'b' => .absent
  | _ => .unknown

private def holds (reference : Char) : Expr Char Bool := .leaf reference id

#guard eval facts (.all [holds 'a', holds 'b', holds 'c']) = .no
#guard eval facts (.all [holds 'a', holds 'c']) = .unknown
#guard eval facts (.any [holds 'a', holds 'c']) = .yes
#guard eval facts (.any [holds 'b', holds 'c']) = .unknown
#guard eval facts (.not (holds 'b')) = .yes
#guard eval facts (.not (holds 'c')) = .unknown
#guard eval facts (.all []) = .yes
#guard eval facts (.any []) = .no

end Rigor.Condition
