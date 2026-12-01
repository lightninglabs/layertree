import LayerTree

/-!
# Axiom audit

`#print axioms` for the headline theorems. The expected output for each is
the three standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound`)
and nothing else: in particular no `sorryAx`. The build fails if any
theorem below is missing; the CI job additionally greps this file's output
for `sorry`.
-/

open LayerTree

-- Tree
#print axioms Tree.fold_sound
#print axioms Tree.root_inj
#print axioms Tree.path_maintenance
#print axioms Tree.path_maintenance_valid
-- Transitions
#print axioms Steps.sound
#print axioms Steps.sum
#print axioms payable
#print axioms exit_available
#print axioms ExitK.no_inflation
#print axioms ExitK.exact_conservation
#print axioms ExitK.single_sound
#print axioms ExitK.pays_exit_key
#print axioms join_sound
#print axioms update_sound
#print axioms claim_sound
#print axioms claim_evictable
#print axioms claim_not_final
#print axioms terminal_no_leaf
#print axioms ExitKT.terminal_conservation
#print axioms ExitKT.single_terminal
#print axioms Tree.Sparse.unique
#print axioms Tree.Sparse.one_position
#print axioms Tree.Sparse.absent
#print axioms sparseJoin_sound
#print axioms sparse_collision_rejected
-- Cohort
#print axioms Tree.sweepPayouts_total
#print axioms evictSubtree_sound
#print axioms rewrite_sound
#print axioms rewrite_exit_conservation
#print axioms rewrite_payout_conservation
#print axioms rewrite_final_authorised
#print axioms rewrite_unsigned_change
#print axioms detach_sound
#print axioms detach_member_payable
#print axioms rewrite_reclaimable_change
#print axioms rewrite_transfer_sound
#print axioms merge_sound
#print axioms reclaim_sound
#print axioms reclaim_only_flagged
-- Trace
#print axioms Reachable.ledger
#print axioms Reachable.all
#print axioms Reachable.wf
#print axioms Reachable.dust
#print axioms Reachable.evictable
#print axioms Reachable.seqAbove
#print axioms Accepts.sound
#print axioms Chain.sound
#print axioms chain_state
-- Voucher
#print axioms voucher_no_replay
#print axioms Voucher.canRedeem_iff
#print axioms voucher_survives_topup
#print axioms self_voucher_fixed
#print axioms final_never_carved
#print axioms detach_partition
#print axioms voucher_survives_detach
-- Receive
#print axioms merge_body_preserved
#print axioms merge_source_monotone
#print axioms merge_stale_rejected
#print axioms merge_target_free
#print axioms merge_spent_stays_spent
#print axioms merge_no_overpay
#print axioms merge_cycle_overpays
#print axioms Reachable.exit_value
-- Binding
#print axioms witness_root_binds
#print axioms ccv_input_binds
-- Encoding
#print axioms Encoding.serializeLeaf_inj
#print axioms Encoding.serializeNode_inj
#print axioms Encoding.enc64_eq_minimal
#print axioms Encoding.minimalLE_two_pow_32_length
#print axioms Encoding.scriptNum_two_pow_31_length
#print axioms Encoding.scriptNum_neg_max31_succ
#print axioms Encoding.seqFinalFull_succ_length
#print axioms Encoding.seqFinalMid_succ_length
#print axioms Encoding.padz_unique
#print axioms Encoding.padz_scriptNum_neg_seq
#print axioms Encoding.padz_scriptNum_nonneg
#print axioms Encoding.posLo_minimal_iff
#print axioms Encoding.posLo_valid_depth_iff
#print axioms Encoding.padz_scriptNum
-- Voucher, executing a redemption
#print axioms voucher_detach_canRedeem_iff
#print axioms partial_voucher_frozen_by_detach
#print axioms full_drain_same_slot
#print axioms full_drain_lowers_seq
-- Script: what the scripts check
#print axioms Script.seqStep_claimedSource
#print axioms Script.seqStep_unguarded_resets
#print axioms Script.seqStep_unguarded_decrements
#print axioms Script.mergeLevel_exact
#print axioms Script.mergeStep_negative_zero_drains
#print axioms Script.TreeTx.at_most_one
#print axioms Script.join_funded
#print axioms Script.join_unguarded_insolvent
#print axioms Script.Msg.parse_unique
#print axioms Script.Msg.splice
#print axioms Script.posOk_iff
#print axioms Script.committed_all
#print axioms Script.committed_weaker_free
#print axioms Script.machineWidth_hash_iff
#print axioms Script.DetachHeight.child
#print axioms Script.branch_increase_iff
#print axioms Script.branch_transfer_iff
#print axioms Script.rewrite_branch
#print axioms Script.branch_drain
#print axioms Script.fold_append
#print axioms Script.join_member_can_exit
#print axioms Script.short_proof_strands
