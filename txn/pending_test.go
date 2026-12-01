package txn

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/wire"

	"github.com/roasbeef/layertree/script"
	"github.com/roasbeef/layertree/tree"
)

// The pending-leaf receive end to end (spec 7.5.4, 7.9 rule 8, 7.11), as
// tools/test_scripts.py's PendingWorld lays it out: a pending leaf P owned
// by the operator ("operator-owner"), paid to the recipient ("rcpt-exit"),
// reclaimable at height 700,000, and the recipient's landing leaf L at its
// sibling, owned by and exiting to the recipient. The cases run inside
// TestTransitionsEndToEnd (tierCases adds them to the FULL, MID, CCV and
// CCV0 matrices) and the negatives in TestPendingRejects.

// pendingDeadline is P's evict_after, the height RECLAIM_1 and an R1
// reclaim wait for.
const pendingDeadline = 700_000

// pendingReclaimKey is the suite's RECLAIM_KEY, x(sha256("operator-reclaim")).
func pendingReclaimKey() [32]byte { return xonly(sk("operator-reclaim")) }

// pendingOptions is PendingWorld's option set (PendingMidWorld's in MID,
// PendingWorldCCV's in CCV and CCV0):
// EXIT_1 (exact), JOIN_0, JOINK_2, CLAIM^x, RECLAIM_1, CLAIM^m, CLAIM^hm
// and the reclaim form of REWRITE_h at heights 1 and 2 with its ^x form,
// and at any further height a REWRITE_h variant of the case names. When
// the variants name UPDATE_X the tree carries UPDATE^x (the credit-leaf
// configuration), so its rewrites are REWRITE_XR_h (7.9 rule 7); without
// it UPDATE, and the builders accept REWRITE_R_h too.
func pendingOptions(c caseSpec, opKey, treeID [32]byte) Options {
	rk := pendingReclaimKey()
	exitConsent := c.hasVariant("UPDATE_X")
	heights := []int{1, 2}
	for _, v := range c.variants {
		if h := variantHeight(v, "REWRITE_"); h > 2 {
			heights = append(heights, h)
		}
	}
	switch c.tier {
	case CCV, CCV0:
		return script.CCVTreeOptions{
			OperatorKey: opKey, TreeID: treeID, C0: c.tier == CCV0,
			Sparse: c.sparse, ExitKs: []int{1}, JoinHeights: []int{0},
			JoinKs: []int{2}, UpdateX: exitConsent, ClaimX: exitConsent,
			RewriteHeights: heights, RewriteX: exitConsent,
			ReclaimKey: &rk, ClaimM: true, ClaimHM: true,
		}
	case Mid:
		return script.MidTreeOptions{
			OperatorKey: opKey, TreeID: treeID, Sparse: c.sparse,
			ExitKs: []int{1}, JoinHeights: []int{0}, JoinKs: []int{2},
			UpdateX: exitConsent, ClaimX: exitConsent,
			RewriteHeights: heights, RewriteX: exitConsent,
			ReclaimKey: &rk, ClaimM: true, ClaimHM: true,
		}
	}
	return script.FullTreeOptions{
		OperatorKey: opKey, TreeID: treeID, Sparse: c.sparse,
		ExitKs: []int{1}, JoinHeights: []int{0}, JoinKs: []int{2},
		Exact: true, UpdateX: exitConsent, ClaimX: exitConsent,
		RewriteHeights: heights, RewriteX: exitConsent,
		ReclaimKey: &rk, ClaimM: true, ClaimHM: true,
	}
}

// pendingLeaf is PendingWorld.pending: P, reclaimable at deadline.
func (w *world) pendingLeaf(amount uint64, deadline uint32,
	label string) *tree.Leaf {

	h := sha256.Sum256([]byte(label))
	leaf := &tree.Leaf{
		Amount: amount, ExitKey: xonly(sk("rcpt-exit")),
		OwnerKey: xonly(sk("operator-owner")), EvictorKey: pendingReclaimKey(),
		EvictAfter: deadline, Nonce: binary.LittleEndian.Uint32(h[:4]),
	}
	w.fixNonce(leaf)
	return leaf
}

// landingLeaf is PendingWorld.landing: L, the recipient's own, evictable
// by the operator after a long lease.
func (w *world) landingLeaf(amount uint64, label string) *tree.Leaf {
	h := sha256.Sum256([]byte(label))
	rcpt := xonly(sk("rcpt-exit"))
	leaf := &tree.Leaf{
		Amount: amount, ExitKey: rcpt, OwnerKey: rcpt,
		EvictorKey: w.opKey(), EvictAfter: 900_000,
		Nonce: binary.LittleEndian.Uint32(h[:4]),
	}
	w.fixNonce(leaf)
	return leaf
}

// pendingPair places P at 2*pair and L at 2*pair+1, and alice at 0.
func (w *world) pendingPair(pair, pAmt, lAmt uint64) (p, l *tree.Leaf) {
	p = w.pendingLeaf(pAmt, pendingDeadline, fmt.Sprintf("P%d", pair))
	l = w.landingLeaf(lAmt, fmt.Sprintf("L%d", pair))
	w.st.Tree.Leaves[2*pair] = p
	w.st.Tree.Leaves[2*pair+1] = l
	if pair != 0 {
		w.st.Tree.Leaves[0] = w.mkLeaf("alice", 50_000, nil, 0)
	}
	return p, l
}

// merge builds a CLAIM^m (or CLAIM^hm with a preimage) from srcPos into its
// sibling, lowering the source to floor, under a voucher by P's owner. It
// signs without a ledger, which would refuse the levels the builder must.
func merge(w *world, srcPos, floor uint64, preimage *[32]byte) (*Spend,
	*tree.Tree, error) {

	src := w.st.Tree.Leaves[srcPos]
	var ph *[32]byte
	if preimage != nil {
		h := sha256.Sum256(preimage[:])
		ph = &h
	}
	vsig, err := mergeVoucher(w, src, floor, ph)
	if err != nil {
		return nil, nil, err
	}
	return BuildMerge(w.st, srcPos, srcPos^1, floor, vsig, preimage,
		&TxOpts{Inputs: w.fee(600)})
}

// mergeVoucher is P's owner's signature over a merge voucher.
func mergeVoucher(w *world, src *tree.Leaf, floor uint64,
	paymentHash *[32]byte) ([]byte, error) {

	msg := tree.VoucherMMsg(w.treeID(), src, floor, paymentHash)
	return SignSchnorr(sk("operator-owner"), msg[:])
}

// settle is the R3 window settlement: 7,000 of P's 20,000 move into L,
// with the operator's signature alone.
func settle(w *world, x bool) (*Spend, *tree.Tree, error) {
	p, l := w.pendingPair(1, 20_000, 10_000)
	after := map[uint64]*tree.Leaf{
		0: withAmountSeq(p, 13_000, p.Seq),
		1: withAmountSeq(l, 17_000, l.Seq),
	}
	spend, next, err := BuildRewrite(w.st, 1, 1, after, x,
		&TxOpts{Inputs: w.fee(5_000)})
	if err == nil && len(spend.Sigs) != 1 {
		return nil, nil, fmt.Errorf("the settlement has %d signature "+
			"slots, want the operator's alone", len(spend.Sigs))
	}
	return spend, next, err
}

// fullPendingCohort fills the subtree of height h at index 1 with pairs,
// a pending leaf beside its landing leaf (pending_rewrite_full_mid), and
// returns the rewrite that settles every pair (R3), the reclaim form's
// widest witness: no position carries a marker.
func fullPendingCohort(w *world, height int) map[uint64]*tree.Leaf {
	base := uint64(1) << uint(height)
	after := make(map[uint64]*tree.Leaf)
	for j := uint64(0); j < base/2; j++ {
		p := w.pendingLeaf(20_000, pendingDeadline, fmt.Sprintf("P%d", j))
		l := w.landingLeaf(10_000, fmt.Sprintf("L%d", j))
		w.st.Tree.Leaves[base+2*j], w.st.Tree.Leaves[base+2*j+1] = p, l
		after[2*j] = withAmountSeq(p, 13_000, p.Seq)
		after[2*j+1] = withAmountSeq(l, 17_000, l.Seq)
	}
	return after
}

// modeFlag checks, under CCV, the output-0 mode flag a reclaim-form
// rewrite was built with (spec 4.6): the bottom witness element, 0x01 for
// DEDUCT when the rewrite frees value and empty for assign otherwise.
// Elsewhere the rewrite has no flag and the check passes.
func modeFlag(deduct bool, build func(w *world) (*Spend, *tree.Tree,
	error)) func(w *world) (*Spend, *tree.Tree, error) {

	return func(w *world) (*Spend, *tree.Tree, error) {
		spend, next, err := build(w)
		if err != nil || !w.r.tier.ccv() {
			return spend, next, err
		}
		want := []byte{}
		if deduct {
			want = []byte{0x01}
		}
		if !bytes.Equal(spend.Stack[0], want) {
			return nil, nil, fmt.Errorf("output-0 mode flag %x, want %x",
				spend.Stack[0], want)
		}
		return spend, next, nil
	}
}

// pendingCases are the pending-leaf receive cases at one depth and
// profile, in FULL, MID, CCV and CCV0: the merges, RECLAIM_1, and the
// reclaim form of the rewrite settling, reclaiming, rolling and topping
// up. The sparse profile has RECLAIM_1 alone, since the merges and the
// rewrite are dense scripts. MID and CCV0 at D = 16 add the full
// reclaim-form rewrite at h = 5, the widest that fits the 1,000-element
// stack limit (spec 4.5, 4.6). Under CCV the rewrites check the output-0
// mode flag the builder chose, and one negative case runs the reclaim
// with that flag forced to assign, which the replay must see fail.
func pendingCases(s caseSpec) []txCase {
	s.pending = true
	sx := s.withVariant("UPDATE_X")
	preimage := sha256.Sum256([]byte("receive-preimage"))
	free := func(w *world) []*wire.TxOut {
		return []*wire.TxOut{wire.NewTxOut(20_000, p2wpkh(w.t))}
	}
	// R1: the expired pending leaf is emptied with no payout; its value is
	// the transaction's.
	reclaimRewrite := modeFlag(true, func(w *world) (*Spend, *tree.Tree,
		error) {

		_, l := w.pendingPair(1, 20_000, 10_000)
		spend, next, err := BuildRewrite(w.st, 1, 1,
			map[uint64]*tree.Leaf{1: l}, false, &TxOpts{
				LockTime: pendingDeadline, Inputs: w.fee(600),
				Outputs: free(w),
			})
		if err == nil && spend.Tx.TxOut[1].Value != 20_000 {
			return nil, nil, fmt.Errorf("the reclaim paid an output " +
				"before the free one")
		}
		return spend, next, err
	})
	reclaim := txCase{
		name: "RECLAIM_1", caseSpec: s,
		build: func(w *world) (*Spend, *tree.Tree, error) {
			p := w.pendingLeaf(20_000, pendingDeadline, "P")
			pos := w.slot(p, 2, w.st.Tree)
			w.st.Tree.Leaves[pos] = p
			a := w.mkLeaf("alice", 50_000, nil, 0)
			w.st.Tree.Leaves[w.slot(a, 0, w.st.Tree)] = a
			return BuildReclaim(w.st, pos, &TxOpts{
				LockTime: pendingDeadline, Inputs: w.fee(600),
				Outputs: free(w),
			})
		},
	}
	if s.sparse {
		return []txCase{reclaim}
	}
	cases := []txCase{reclaim}
	if (s.tier == Mid || s.tier == CCV0) && s.depth == 16 {
		s5 := s.withVariant("UPDATE_X").withVariant("REWRITE_5")
		cases = append(cases, txCase{
			name: "REWRITE_XR_5 full settle", caseSpec: s5,
			build: modeFlag(false, func(w *world) (*Spend, *tree.Tree,
				error) {

				after := fullPendingCohort(w, 5)
				spend, next, err := BuildRewrite(w.st, 5, 1, after,
					true, &TxOpts{Inputs: w.fee(5_000)})
				if err == nil && len(spend.Sigs) != 1 {
					return nil, nil, fmt.Errorf("the settlement has %d "+
						"signature slots, want the operator's alone",
						len(spend.Sigs))
				}
				return spend, next, err
			}),
		}, txCase{
			// Every pending leaf rolls into the next window's after
			// the deadline: each takes R1, whose block carries the
			// lease elements beside a full new leaf, the reclaim form's
			// widest 0xC0 witness for a cohort of pairs.
			name: "REWRITE_XR_5 full roll", caseSpec: s5,
			build: modeFlag(false, func(w *world) (*Spend, *tree.Tree,
				error) {

				after := fullPendingCohort(w, 5)
				for off := uint64(0); off < 32; off += 2 {
					after[off] = w.pendingLeaf(20_000,
						pendingDeadline+1_008, fmt.Sprintf("Pr%d", off))
					after[off+1] = w.st.Tree.Leaves[32+off+1]
				}
				return BuildRewrite(w.st, 5, 1, after, true, &TxOpts{
					LockTime: pendingDeadline, Inputs: w.fee(5_000),
				})
			}),
		})
	}
	cases = append(cases, []txCase{{
		name: "CLAIM_M", caseSpec: s,
		build: func(w *world) (*Spend, *tree.Tree, error) {
			w.pendingPair(1, 20_000, 10_000)
			return merge(w, 2, 17_500, nil)
		},
	}, {
		name: "CLAIM_M right", caseSpec: s,
		build: func(w *world) (*Spend, *tree.Tree, error) {
			p, l := w.pendingPair(2, 20_000, 10_000)
			w.st.Tree.Leaves[4], w.st.Tree.Leaves[5] = l, p
			return merge(w, 5, 17_000, nil)
		},
	}, {
		name: "CLAIM_M drain", caseSpec: s,
		build: func(w *world) (*Spend, *tree.Tree, error) {
			w.pendingPair(1, 20_000, 10_000)
			spend, next, err := merge(w, 2, 0, nil)
			if err == nil && next.Leaves[2] != nil {
				return nil, nil, fmt.Errorf("the drained source is not E_0")
			}
			return spend, next, err
		},
	}, {
		name: "CLAIM_HM", caseSpec: s,
		build: func(w *world) (*Spend, *tree.Tree, error) {
			w.pendingPair(1, 20_000, 10_000)
			return merge(w, 2, 17_000, &preimage)
		},
	}, {
		name: "REWRITE_R_1 transfer", caseSpec: s,
		build: modeFlag(false, func(w *world) (*Spend, *tree.Tree, error) {
			return settle(w, false)
		}),
	}, {
		name: "REWRITE_XR_1 transfer", caseSpec: sx,
		build: modeFlag(false, func(w *world) (*Spend, *tree.Tree, error) {
			return settle(w, true)
		}),
	}, {
		name: "REWRITE_R_1 reclaim", caseSpec: s, build: reclaimRewrite,
	}, {
		// Rule 3's amount-only increase of the pending leaf, which the
		// operator makes alone, funded by another input: under CCV the
		// net increase takes the assign mode.
		name: "REWRITE_R_1 top-up", caseSpec: s,
		build: modeFlag(false, func(w *world) (*Spend, *tree.Tree, error) {
			p, l := w.pendingPair(1, 20_000, 10_000)
			return BuildRewrite(w.st, 1, 1, map[uint64]*tree.Leaf{
				0: withAmountSeq(p, 25_000, p.Seq), 1: l,
			}, false, &TxOpts{Inputs: w.fee(10_000)})
		}),
	}, {
		// Two pairs in one rewrite under ^x: one settles, the other's
		// expired pending leaf rolls into the next window's; the
		// operator alone signs.
		name: "REWRITE_XR_2 settle+roll", caseSpec: sx,
		build: modeFlag(false, func(w *world) (*Spend, *tree.Tree, error) {
			p, l := w.pendingPair(2, 20_000, 10_000)
			pb := w.pendingLeaf(9_000, pendingDeadline, "Pb")
			lb := w.landingLeaf(4_000, "Lb")
			w.st.Tree.Leaves[6], w.st.Tree.Leaves[7] = pb, lb
			after := map[uint64]*tree.Leaf{
				0: withAmountSeq(p, 13_000, p.Seq),
				1: withAmountSeq(l, 17_000, l.Seq),
				2: w.pendingLeaf(9_000, pendingDeadline+1_008, "Pb2"),
				3: lb,
			}
			spend, next, err := BuildRewrite(w.st, 2, 1, after, true,
				&TxOpts{LockTime: pendingDeadline, Inputs: w.fee(5_000)})
			if err == nil && len(spend.Sigs) != 1 {
				return nil, nil, fmt.Errorf("the settlement has %d "+
					"signature slots, want the operator's alone",
					len(spend.Sigs))
			}
			return spend, next, err
		}),
	}, {
		// The reclaim form keeps rule 5 for an ordinary leaf: bob's exit
		// in the other pair is signed by bob and paid to his exit key on
		// output 1, beside an operator-only transfer. Under CCV the
		// payout is a DEDUCT call, so the residual output 0 must reach
		// is the input less bob's amount, and the rewrite takes assign.
		name: "REWRITE_R_2 transfer+exit", caseSpec: s,
		build: modeFlag(false, func(w *world) (*Spend, *tree.Tree, error) {
			p, l := w.pendingPair(2, 20_000, 10_000)
			opKey := w.opKey()
			w.st.Tree.Leaves[6] = w.mkLeaf("bob", 125_000, &opKey, 800_000)
			after := map[uint64]*tree.Leaf{
				0: withAmountSeq(p, 13_000, p.Seq),
				1: withAmountSeq(l, 17_000, l.Seq),
			}
			spend, next, err := BuildRewrite(w.st, 2, 1, after, false,
				&TxOpts{Inputs: w.fee(5_000)})
			if err == nil && (len(spend.Sigs) != 2 ||
				spend.Tx.TxOut[1].Value != 125_000) {

				return nil, nil, fmt.Errorf("the rewrite has %d "+
					"signature slots, want bob's and the operator's, "+
					"and bob paid on output 1", len(spend.Sigs))
			}
			return spend, next, err
		}),
	}}...)
	if s.tier.ccv() {
		// The reclaim's value cannot be routed without DEDUCT: the
		// same signed spend with the mode flag forced to assign makes
		// output 0 owe the whole input, which out0 == ns contradicts,
		// so the replay must see the script fail (spec 4.6).
		cases = append(cases, txCase{
			name: "REWRITE_R_1 reclaim under assign", caseSpec: s,
			build: reclaimRewrite, expectFail: true,
			tamper: func(s *Spend) { s.Stack[0] = []byte{} },
		})
	}
	return cases
}

// pendingReject is one input the pending builders refuse before signing,
// in a dense pending world of depth 4 unless it names a depth and
// variants, in every tier that carries the scripts unless it names some.
type pendingReject struct {
	name     string
	tiers    []Tier
	depth    int
	variants []string
	build    func(w *world) error
}

// pendingRejects are the negatives of the pending-leaf builders, one per
// rule the scripts enforce.
func pendingRejects() []pendingReject {
	transfer := func(w *world, edit func(l *tree.Leaf),
		lAfter func(l *tree.Leaf) *tree.Leaf) error {

		p, l := w.pendingPair(1, 20_000, 10_000)
		edit(l)
		_, _, err := BuildRewrite(w.st, 1, 1, map[uint64]*tree.Leaf{
			0: withAmountSeq(p, 13_000, p.Seq), 1: lAfter(l),
		}, false, &TxOpts{Inputs: w.fee(5_000)})
		return err
	}
	raised := func(l *tree.Leaf) *tree.Leaf {
		return withAmountSeq(l, 17_000, l.Seq)
	}
	same := func(*tree.Leaf) {}
	mergeAfter := func(edit func(p, l *tree.Leaf), floor uint64) func(w *world) error {
		return func(w *world) error {
			p, l := w.pendingPair(1, 20_000, 10_000)
			edit(p, l)
			_, _, err := merge(w, 2, floor, nil)
			return err
		}
	}
	none := func(p, l *tree.Leaf) {}
	return []pendingReject{{
		name: "merge into a non-sibling",
		build: func(w *world) error {
			p, _ := w.pendingPair(1, 20_000, 10_000)
			tgt := w.landingLeaf(10_000, "L4")
			w.st.Tree.Leaves[4] = tgt
			vsig, err := mergeVoucher(w, p, 17_000, nil)
			if err != nil {
				return nil
			}
			_, _, err = BuildMerge(w.st, 2, 4, 17_000, vsig, nil,
				&TxOpts{Inputs: w.fee(600)})
			return err
		},
	}, {
		name: "merge into a target the source's exit key does not own",
		build: mergeAfter(func(p, l *tree.Leaf) {
			l.OwnerKey = xonly(sk("operator-owner"))
		}, 17_000),
	}, {
		name: "merge into a target that exits to another key",
		build: mergeAfter(func(p, l *tree.Leaf) {
			l.ExitKey = xonly(sk("elsewhere-exit"))
		}, 17_000),
	}, {
		name: "merge into a reclaimable target",
		build: mergeAfter(func(p, l *tree.Leaf) {
			l.EvictorKey = pendingReclaimKey()
		}, 17_000),
	}, {
		name: "merge from a SEQ_FINAL source",
		build: func(w *world) error {
			return mergeAfter(func(p, l *tree.Leaf) {
				p.Seq = w.r.tier.SeqFinal()
			}, 17_000)(w)
		},
	}, {
		name:  "merge to the source's own amount",
		build: mergeAfter(none, 20_000),
	}, {
		name:  "merge to a sub-dust level",
		build: mergeAfter(none, 200),
	}, {
		name:  "merge to a level above the source",
		build: mergeAfter(none, 20_001),
	}, {
		name: "merge with a voucher over another level",
		build: func(w *world) error {
			p, _ := w.pendingPair(1, 20_000, 10_000)
			vsig, err := mergeVoucher(w, p, 16_000, nil)
			if err != nil {
				return nil
			}
			_, _, err = BuildMerge(w.st, 2, 3, 17_000, vsig, nil,
				&TxOpts{Inputs: w.fee(600)})
			return err
		},
	}, {
		name: "reclaim of a leaf that is not reclaimable",
		build: func(w *world) error {
			w.pendingPair(1, 20_000, 10_000)
			_, _, err := BuildReclaim(w.st, 3, &TxOpts{
				LockTime: 900_000, Inputs: w.fee(600),
			})
			return err
		},
	}, {
		name: "reclaim before the deadline",
		build: func(w *world) error {
			w.pendingPair(1, 20_000, 10_000)
			_, _, err := BuildReclaim(w.st, 2, &TxOpts{
				LockTime: pendingDeadline - 1, Inputs: w.fee(600),
			})
			return err
		},
	}, {
		name: "transfer whose sibling is raised by less",
		build: func(w *world) error {
			return transfer(w, same, func(l *tree.Leaf) *tree.Leaf {
				return withAmountSeq(l, 16_999, l.Seq)
			})
		},
	}, {
		name: "transfer whose sibling is unchanged",
		build: func(w *world) error {
			return transfer(w, same, func(l *tree.Leaf) *tree.Leaf {
				return l
			})
		},
	}, {
		name: "transfer whose sibling's body changes beside the raise",
		build: func(w *world) error {
			return transfer(w, same, func(l *tree.Leaf) *tree.Leaf {
				n := raised(l)
				n.EvictAfter++
				return n
			})
		},
	}, {
		name: "transfer into a sibling the exit key does not own",
		build: func(w *world) error {
			return transfer(w, func(l *tree.Leaf) {
				l.OwnerKey = xonly(sk("operator-owner"))
			}, raised)
		},
	}, {
		name: "transfer into a sibling that exits to another key",
		build: func(w *world) error {
			return transfer(w, func(l *tree.Leaf) {
				l.ExitKey = xonly(sk("elsewhere-exit"))
			}, raised)
		},
	}, {
		name: "transfer into a reclaimable sibling",
		build: func(w *world) error {
			return transfer(w, func(l *tree.Leaf) {
				l.EvictorKey = pendingReclaimKey()
			}, raised)
		},
	}, {
		name: "R1 reclaim in a rewrite before the deadline",
		build: func(w *world) error {
			_, l := w.pendingPair(1, 20_000, 10_000)
			_, _, err := BuildRewrite(w.st, 1, 1,
				map[uint64]*tree.Leaf{1: l}, false, &TxOpts{
					LockTime: pendingDeadline - 1, Inputs: w.fee(600),
				})
			return err
		},
	}, {
		name: "reclaim-form rewrite at height 0",
		build: func(w *world) error {
			p, _ := w.pendingPair(1, 20_000, 10_000)
			_, _, err := BuildRewrite(w.st, 0, 2, map[uint64]*tree.Leaf{
				0: withAmountSeq(p, 25_000, p.Seq),
			}, false, &TxOpts{Inputs: w.fee(10_000)})
			return err
		},
	}, {
		// A full reclaim-form rewrite at h = 6 needs 64 positions of 22
		// elements, past the 1,000-element limit of the 0xC0 tiers
		// (spec 4.5, 4.6); h = 5 is the widest that fits, and the
		// end-to-end suite builds it.
		name:  "full reclaim-form rewrite at h = 6 past the stack limit",
		tiers: []Tier{Mid, CCV0}, depth: 16, variants: []string{"UPDATE_X", "REWRITE_6"},
		build: func(w *world) error {
			after := fullPendingCohort(w, 6)
			_, _, err := BuildRewrite(w.st, 6, 1, after, true,
				&TxOpts{Inputs: w.fee(5_000)})
			if err != nil && !strings.Contains(err.Error(), "stack limit") {
				return fmt.Errorf("refused for another reason: %w", err)
			}
			return err
		},
	}}
}

// TestPendingRejects checks that the pending builders refuse what the
// scripts reject, in FULL, MID, CCV and CCV0, and that the MIN tier, whose
// scripts do not carry the pending-leaf receive, refuses them.
func TestPendingRejects(t *testing.T) {
	for _, tier := range []Tier{Full, Mid, CCV, CCV0} {
		for _, c := range pendingRejects() {
			c := c
			if c.tiers != nil && !slices.Contains(c.tiers, tier) {
				continue
			}
			depth := c.depth
			if depth == 0 {
				depth = 4
			}
			t.Run(fmt.Sprintf("%v/%s", tier, c.name), func(t *testing.T) {
				w := newWorld(t, caseSpec{
					tier: tier, depth: depth, variants: c.variants,
					pending: true,
				})
				err := c.build(w)
				if err == nil {
					t.Fatal("builder accepted it")
				}
				t.Log(err)
			})
		}
	}
	t.Run("MIN refuses the pending builders", func(t *testing.T) {
		w := newWorld(t, caseSpec{tier: Min, depth: 4})
		if _, _, err := BuildMerge(w.st, 2, 3, 17_000, nil, nil,
			nil); err == nil {

			t.Fatal("BuildMerge accepted a MIN tree")
		}
		if _, _, err := BuildReclaim(w.st, 2, nil); err == nil {
			t.Fatal("BuildReclaim accepted a MIN tree")
		}
	})
}
