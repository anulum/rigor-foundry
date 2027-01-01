-- SPDX-License-Identifier: Apache-2.0
-- Apache License 2.0; see LICENSE.
-- © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
-- © Code 2020–2027 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- RigorFoundry — every claimed theorem, for the check of its axioms (tools/check_lean_axioms.py)
import RigorFormal

#print axioms Rigor.Condition.decision_stays
#print axioms Rigor.Condition.unknown_needs_an_unknown_fact
#print axioms Rigor.Condition.complete_facts_agree
#print axioms Rigor.Ledger.every_id_is_spent_once
#print axioms Rigor.Ledger.replay_is_refused
#print axioms Rigor.Ledger.history_stays
#print axioms Rigor.Ledger.recovery_is_recorded
#print axioms Rigor.Ledger.anchor_stays
#print axioms Rigor.Ledger.anchor_selects_one_history
#print axioms Rigor.Quorum.enough_people
#print axioms Rigor.Quorum.own_reviews_do_not_count
#print axioms Rigor.Quorum.one_key_is_one_reviewer
#print axioms Rigor.Quorum.more_reviews_keep_acceptance
