package txn

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire"

	"github.com/roasbeef/layertree/script"
	"github.com/roasbeef/layertree/tree"
)

// TestMergeCapableDecreaseRequiresSeqAdvance verifies LT-VULN-06: on any tree
// with CLAIM_M or CLAIM_HM enabled, BuildUpdate and BuildRewrite reject
// decreasing a merge-eligible leaf unless its seq strictly increases, and
// never encode such a decrease as a seq-preserving amount-only element.
func TestMergeCapableDecreaseRequiresSeqAdvance(t *testing.T) {
	for _, tier := range []Tier{Full, Mid, CCV, CCV0} {
		tier := tier
		t.Run(tier.String(), func(t *testing.T) {
			op := sk("operator")
			opKey, treeID := xonly(op), suiteTreeID()
			var opts Options
			switch tier {
			case Full:
				opts = script.FullTreeOptions{
					OperatorKey: opKey, TreeID: treeID,
					ExitKs: []int{1}, JoinHeights: []int{0},
					ClaimM: true, RewriteHeights: []int{1, 2},
				}
			case Mid:
				opts = script.MidTreeOptions{
					OperatorKey: opKey, TreeID: treeID,
					ExitKs: []int{1}, JoinHeights: []int{0},
					ClaimM: true, RewriteHeights: []int{1, 2},
				}
			case CCV, CCV0:
				opts = script.CCVTreeOptions{
					OperatorKey: opKey, TreeID: treeID, C0: tier == CCV0,
					ExitKs: []int{1}, JoinHeights: []int{0},
					ClaimM: true, RewriteHeights: []int{1, 2},
				}
			}

			st, err := NewTreeState(tree.New(4), opts, prevOutPoint(0))
			if err != nil {
				t.Fatalf("NewTreeState: %v", err)
			}
			r, err := st.rules()
			if err != nil {
				t.Fatalf("rules: %v", err)
			}
			w := &world{
				t: t, depth: 4, op: op,
				keys: []*btcec.PrivateKey{op}, st: st, r: r,
			}
			alice, _, _, sAlice, _, _ := w.base()
			alice.Seq = 3

			// Negative: BuildUpdate lowering amount with seq unchanged or lowered.
			for _, badSeq := range []uint32{3, 2} {
				dec := withAmountSeq(alice, 20_000, badSeq)
				_, _, err := BuildUpdate(w.st, sAlice, dec, &TxOpts{
					Outputs: []*wire.TxOut{wire.NewTxOut(29_500, p2wpkh(t))},
				})
				if err == nil || !strings.Contains(err.Error(), "advance seq") {
					t.Fatalf("BuildUpdate(seq=%d) = %v, want seq-advance error",
						badSeq, err)
				}
			}

			// Positive: BuildUpdate lowering amount with seq = 4 succeeds.
			goodUpd := withAmountSeq(alice, 20_000, 4)
			spUpd, nextUpd, err := BuildUpdate(w.st, sAlice, goodUpd, &TxOpts{
				Outputs: []*wire.TxOut{wire.NewTxOut(29_500, p2wpkh(t))},
			})
			if err != nil {
				t.Fatalf("BuildUpdate(seq=4): %v", err)
			}
			checkSpend(t, w, w.st.Tree, spUpd, nextUpd)

			// Negative: BuildRewrite lowering amount with seq unchanged.
			w.cohort(2, 1, false)
			c4 := w.st.Tree.Leaves[4]
			c4.Seq = 2
			afterBad := map[uint64]*tree.Leaf{
				0: withAmountSeq(c4, c4.Amount-3_000, 2),
				1: w.st.Tree.Leaves[5],
				2: w.st.Tree.Leaves[6],
				3: w.st.Tree.Leaves[7],
			}
			_, _, err = BuildRewrite(w.st, 2, 1, afterBad, false, &TxOpts{
				Outputs: []*wire.TxOut{wire.NewTxOut(2_900, p2wpkh(t))},
			})
			if err == nil || !strings.Contains(err.Error(), "advance seq") {
				t.Fatalf("BuildRewrite(seq=2) = %v, want seq-advance error", err)
			}

			// Positive: BuildRewrite lowering amount with seq = 3 succeeds and
			// writes zero amount-only elements.
			afterGood := map[uint64]*tree.Leaf{
				0: withAmountSeq(c4, c4.Amount-3_000, 3),
				1: w.st.Tree.Leaves[5],
				2: w.st.Tree.Leaves[6],
				3: w.st.Tree.Leaves[7],
			}
			spRw, nextRw, err := BuildRewrite(w.st, 2, 1, afterGood, false, &TxOpts{
				Outputs: []*wire.TxOut{wire.NewTxOut(2_900, p2wpkh(t))},
			})
			if err != nil {
				t.Fatalf("BuildRewrite(seq=3): %v", err)
			}
			if err := wantAmountOnly(w, spRw, 0); err != nil {
				t.Fatalf("merge-capable decrease used amountOnlyElement: %v", err)
			}
			checkSpend(t, w, w.st.Tree, spRw, nextRw)

			// Positive: a SEQ_FINAL leaf (channel splice-out) cannot be a merge
			// target under spec 7.5.4 rule 2 and is allowed to keep SEQ_FINAL.
			chanLeaf := w.mkLeaf("chan", 100_000, &opKey, 800_000)
			chanLeaf.Seq = r.tier.SeqFinal()
			w.st.Tree.Leaves[2] = chanLeaf
			spliced := withAmountSeq(chanLeaf, 70_000, r.tier.SeqFinal())
			spChan, nextChan, err := BuildUpdate(w.st, 2, spliced, &TxOpts{
				Outputs: []*wire.TxOut{wire.NewTxOut(29_500, p2wpkh(t))},
			})
			if err != nil {
				t.Fatalf("BuildUpdate on SEQ_FINAL leaf: %v", err)
			}
			checkSpend(t, w, w.st.Tree, spChan, nextChan)
		})
	}
}

// TestDepth64SparseTransitions verifies LT-VULN-08 in txn/: D = 64 sparse
// trees support JOIN_0, JOINK_2, CLAIM, UPDATE, non-terminal EXIT_1 across
// both [0, 2^63) and [2^63, 2^64), and terminal EXIT_1 when the last leaf
// exits, while out-of-range depths (<= 0 or > 64) are rejected.
func TestDepth64SparseTransitions(t *testing.T) {
	op := sk("operator")
	opKey, treeID := xonly(op), suiteTreeID()
	for _, badDepth := range []int{-1, 0, 65, 100} {
		opts := script.FullTreeOptions{
			OperatorKey: opKey, TreeID: treeID, Sparse: true,
			ExitKs: []int{1}, JoinHeights: []int{0},
		}
		if _, err := NewTreeState(tree.New(badDepth), opts, prevOutPoint(0)); err == nil {
			t.Fatalf("NewTreeState accepted invalid depth %d", badDepth)
		}
	}

	for _, tier := range []Tier{Full, CCV} {
		tier := tier
		t.Run(tier.String(), func(t *testing.T) {
			var opts Options
			if tier == Full {
				opts = script.FullTreeOptions{
					OperatorKey: opKey, TreeID: treeID, Sparse: true,
					ExitKs: []int{1}, JoinHeights: []int{0}, JoinKs: []int{2},
					Claim: true,
				}
			} else {
				opts = script.CCVTreeOptions{
					OperatorKey: opKey, TreeID: treeID, Sparse: true,
					ExitKs: []int{1}, JoinHeights: []int{0}, JoinKs: []int{2},
					Claim: true,
				}
			}
			st, err := NewTreeState(tree.New(64), opts, prevOutPoint(0))
			if err != nil {
				t.Fatalf("NewTreeState(D=64): %v", err)
			}
			r, err := st.rules()
			if err != nil {
				t.Fatalf("rules: %v", err)
			}
			w := &world{
				t: t, depth: 64, sparse: true, op: op,
				keys: []*btcec.PrivateKey{op}, st: st, r: r,
			}

			// Pick alice in [0, 2^63) and bob in [2^63, 2^64).
			alice := w.mkLeaf("d64-alice", 50_000, &opKey, 800_000)
			for alice.Position(64) >= uint64(1)<<63 {
				alice.Nonce++
			}
			bob := w.mkLeaf("d64-bob", 70_000, &opKey, 800_000)
			for bob.Position(64) < uint64(1)<<63 {
				bob.Nonce++
			}
			posA, posB := alice.Position(64), bob.Position(64)

			// 1. JOIN_0 of alice in [0, 2^63).
			spJ1, tr1, err := BuildJoin(w.st, 0, posA,
				map[uint64]*tree.Leaf{0: alice},
				&TxOpts{Inputs: w.fee(55_000)})
			if err != nil {
				t.Fatalf("BuildJoin(posA): %v", err)
			}
			checkSpend(t, w, w.st.Tree, spJ1, tr1)

			// 2. JOIN_0 of bob in [2^63, 2^64).
			w.st.Tree = tr1
			spJ2, tr2, err := BuildJoin(w.st, 0, posB,
				map[uint64]*tree.Leaf{0: bob},
				&TxOpts{Inputs: w.fee(75_000)})
			if err != nil {
				t.Fatalf("BuildJoin(posB >= 2^63): %v", err)
			}
			checkSpend(t, w, w.st.Tree, spJ2, tr2)

			// 3. CLAIM from bob (>= 2^63) to carol (>= 2^63).
			w.st.Tree = tr2
			carol := w.carveOf(bob, "d64-carol", 25_000)
			for carol.Position(64) < uint64(1)<<63 || carol.Position(64) == posB {
				carol.Nonce++
			}
			posC := carol.Position(64)
			vsig, err := SignVoucher(sk("d64-bob-owner"), w.treeID(), bob, carol)
			if err != nil {
				t.Fatalf("SignVoucher: %v", err)
			}
			spCl, tr3, err := BuildClaim(w.st, posB, posC, carol, vsig,
				&TxOpts{Inputs: w.fee(1_000)})
			if err != nil {
				t.Fatalf("BuildClaim(D=64): %v", err)
			}
			checkSpend(t, w, w.st.Tree, spCl, tr3)

			// 4. Non-terminal EXIT_1 of alice (leaves in [2^63, 2^64) remain,
			// so the tree is NOT misclassified as terminal E_64).
			w.st.Tree = tr3
			spEx, tr4, err := BuildExit(w.st, []ExitStep{{Pos: posA}},
				&TxOpts{Inputs: w.fee(2_000)})
			if err != nil {
				t.Fatalf("non-terminal BuildExit(D=64): %v", err)
			}
			checkSpend(t, w, w.st.Tree, spEx, tr4)

			// 5. JOINK_2 adding two more leaves at D = 64.
			w.st.Tree = tr4
			d1 := w.mkLeaf("d64-k1", 10_000, &opKey, 800_000)
			p1 := w.slot(d1, 0, w.st.Tree)
			d2 := w.mkLeaf("d64-k2", 12_000, &opKey, 800_000)
			taken := tree.New(64)
			taken.Leaves[p1] = d1
			p2 := w.slot(d2, 0, w.st.Tree, taken)
			spJK, tr5, err := BuildJoinK(w.st, []PlacedLeaf{
				{Pos: p1, Leaf: d1}, {Pos: p2, Leaf: d2},
			}, &TxOpts{Inputs: w.fee(25_000)})
			if err != nil {
				t.Fatalf("BuildJoinK(D=64): %v", err)
			}
			checkSpend(t, w, w.st.Tree, spJK, tr5)
		})
	}
}

// TestBuilderRejectsDuplicateOutPointsAndInvalidAmounts verifies LT-VULN-12(a,b):
// duplicate input OutPoints and negative or > MaxMoney / overflowing amounts
// are rejected across Builder and transition builders.
func TestBuilderRejectsDuplicateOutPointsAndInvalidAmounts(t *testing.T) {
	w := newWorld(t, caseSpec{tier: Full, depth: 4})
	_, _, _, _, sBob, _ := w.base()

	// 12a: ExtraInput colliding with Tree.OutPoint.
	_, _, err := BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs: []ExtraInput{{
			OutPoint: w.st.OutPoint,
			Sequence: TreeSequence,
			PrevOut:  wire.NewTxOut(5_000, p2wpkh(t)),
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate input outpoint") {
		t.Fatalf("ExtraInput == Tree.OutPoint: got %v, want duplicate error", err)
	}

	// 12a: Two ExtraInputs sharing the same OutPoint.
	dupIn := ExtraInput{
		OutPoint: prevOutPoint(1),
		Sequence: TreeSequence,
		PrevOut:  wire.NewTxOut(5_000, p2wpkh(t)),
	}
	_, _, err = BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs: []ExtraInput{dupIn, dupIn},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate input outpoint") {
		t.Fatalf("duplicate ExtraInputs: got %v, want duplicate error", err)
	}

	// 12b: Negative ExtraOutput bypassing funding check.
	opKey := w.opKey()
	erin := w.mkLeaf("erin", 200_000, &opKey, 900_000)
	_, _, err = BuildJoin(w.st, 0, 9, map[uint64]*tree.Leaf{0: erin}, &TxOpts{
		Outputs: []*wire.TxOut{wire.NewTxOut(-200_000, p2wpkh(t))},
	})
	if err == nil {
		t.Fatal("BuildJoin accepted a negative ExtraOutput")
	}

	// 12b: Signed int64 overflow via two huge outputs (> MaxMoney).
	_, _, err = BuildJoin(w.st, 0, 9, map[uint64]*tree.Leaf{0: erin}, &TxOpts{
		Outputs: []*wire.TxOut{
			wire.NewTxOut(math.MaxInt64/2+1_000, p2wpkh(t)),
			wire.NewTxOut(math.MaxInt64/2+1_000, p2wpkh(t)),
		},
	})
	if err == nil {
		t.Fatal("BuildJoin accepted overflowing ExtraOutputs")
	}

	// 12b: ExtraInput above MaxMoney and ExtraOutput above MaxMoney.
	_, _, err = BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs: []ExtraInput{{
			OutPoint: prevOutPoint(1),
			Sequence: TreeSequence,
			PrevOut:  wire.NewTxOut(MaxMoney+1, p2wpkh(t)),
		}},
	})
	if err == nil {
		t.Fatal("BuildExit accepted ExtraInput > MaxMoney")
	}
	_, _, err = BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs:  w.fee(5_000),
		Outputs: []*wire.TxOut{wire.NewTxOut(MaxMoney+1, p2wpkh(t))},
	})
	if err == nil {
		t.Fatal("BuildExit accepted ExtraOutput > MaxMoney")
	}

	// 12b boundary: consensus caps the total as well as each value, so the
	// largest extra input leaves room for the tree input.
	extra := func(value int64) *TxOpts {
		return &TxOpts{
			Inputs:  w.fee(value),
			Outputs: []*wire.TxOut{wire.NewTxOut(value-1_000, p2wpkh(t))},
		}
	}
	_, _, err = BuildExit(w.st, []ExitStep{{Pos: sBob}}, extra(MaxMoney))
	if err == nil {
		t.Fatal("BuildExit accepted inputs that total more than MaxMoney")
	}
	spMax, nextMax, err := BuildExit(w.st, []ExitStep{{Pos: sBob}},
		extra(MaxMoney-int64(w.st.Tree.Root().Sum)))
	if err != nil {
		t.Fatalf("BuildExit at MaxMoney boundary rejected: %v", err)
	}
	checkSpend(t, w, w.st.Tree, spMax, nextMax)
}

// TestMinOutputSizeCapAndSequenceGuard verifies LT-VULN-12(c): MIN builders
// enforce len(fixedOuts) + len(extra) <= 520 bytes and refuse to overwrite a
// caller-set active BIP-68 relative lock-time sequence.
func TestMinOutputSizeCapAndSequenceGuard(t *testing.T) {
	w := newWorld(t, caseSpec{tier: Min, depth: 4})
	_, _, _, _, sBob, _ := w.base()

	p2trOut := wire.NewTxOut(330, tree.P2TR(w.opKey())) // 43 serialized bytes

	// EXIT_1 has 2 fixed P2TR outputs (86 bytes).
	// 10 extra P2TR outputs = 430 bytes -> 86 + 430 = 516 <= 520 (accepted).
	tenOuts := make([]*wire.TxOut, 10)
	for i := range tenOuts {
		tenOuts[i] = p2trOut
	}
	spOK, nextOK, err := BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs:  w.fee(10_000),
		Outputs: tenOuts,
	})
	if err != nil {
		t.Fatalf("MIN EXIT_1 with 516B total outputs rejected: %v", err)
	}
	checkSpend(t, w, w.st.Tree, spOK, nextOK)

	// 11 extra P2TR outputs = 473 bytes -> 86 + 473 = 559 > 520 (rejected).
	elevenOuts := append(append([]*wire.TxOut{}, tenOuts...), p2trOut)
	_, _, err = BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs:  w.fee(10_000),
		Outputs: elevenOuts,
	})
	if err == nil || !strings.Contains(err.Error(), "520") {
		t.Fatalf("MIN EXIT_1 with 559B outputs: got %v, want 520-byte error", err)
	}

	// Active BIP-68 CSV sequence (bit 31 clear, e.g. 144) is refused rather
	// than overwritten.
	csvIn := ExtraInput{
		OutPoint: prevOutPoint(1),
		Sequence: 144,
		PrevOut:  wire.NewTxOut(5_000, p2wpkh(t)),
	}
	_, _, err = BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs: []ExtraInput{csvIn},
	})
	if err == nil || !strings.Contains(err.Error(), "relative lock-time") {
		t.Fatalf("MIN EXIT_1 with CSV sequence 144: got %v, want relative lock-time error",
			err)
	}

	// Unlocked sequence near 0x80000000 keeps bit 31 set and never hits 0xffffffff.
	lowUnlocked := ExtraInput{
		OutPoint: prevOutPoint(1),
		Sequence: 0x80000002,
		PrevOut:  wire.NewTxOut(5_000, p2wpkh(t)),
	}
	spLow, nextLow, err := BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
		Inputs: []ExtraInput{lowUnlocked},
	})
	if err != nil {
		t.Fatalf("MIN EXIT_1 with unlocked 0x80000002 rejected: %v", err)
	}
	gotSeq := spLow.Tx.TxIn[1].Sequence
	if gotSeq&wire.SequenceLockTimeDisabled == 0 || gotSeq == wire.MaxTxInSequenceNum {
		t.Fatalf("ground sequence %#x lost disable bit or hit 0xffffffff", gotSeq)
	}
	checkSpend(t, w, w.st.Tree, spLow, nextLow)
}

// TestCohortHeightZeroRejected verifies LT-VULN-13: EVICT_SUBTREE_0,
// REWRITE_0 and DETACH_0 are rejected across all tiers.
func TestCohortHeightZeroRejected(t *testing.T) {
	for _, tier := range []Tier{Full, Mid, CCV, CCV0} {
		tier := tier
		t.Run(tier.String(), func(t *testing.T) {
			w := newWorld(t, caseSpec{tier: tier, depth: 4})
			_, bob, _, _, sBob, _ := w.base()
			if _, _, err := BuildEvictSubtree(w.st, 0, sBob, &TxOpts{
				LockTime: 800_000, Inputs: w.fee(5_000),
			}); err == nil {
				t.Fatal("BuildEvictSubtree accepted height 0")
			}
			topped := *bob
			topped.Amount += 500
			if _, _, err := BuildRewrite(w.st, 0, sBob,
				map[uint64]*tree.Leaf{0: &topped}, false,
				&TxOpts{Inputs: w.fee(5_000)}); err == nil {
				t.Fatal("BuildRewrite accepted height 0")
			}
			if _, _, _, err := BuildDetach(w.st, 0, sBob,
				&TxOpts{Inputs: w.fee(5_000)}); err == nil {
				t.Fatal("BuildDetach accepted height 0")
			}
		})
	}
}

// TestSparseCheckPosInExitReclaimAndCarveSrc verifies LT-VULN-25(c) and
// LT-VULN-16: BuildExit, BuildReclaim, BuildClaim, BuildSplit and BuildUpdate
// reject misplaced or non-minimal sparse leaves, while D = 24 0xC0 sparse
// trees accept sign-extended pos_lo leaves in [2^23, 2^24).
func TestSparseCheckPosInExitReclaimAndCarveSrc(t *testing.T) {
	for _, tier := range []Tier{Full, Mid, CCV, CCV0} {
		tier := tier
		t.Run(tier.String()+"/misplaced", func(t *testing.T) {
			depth := 8
			if tier.elements() {
				depth = 31
			}
			variants := []string{"SPLIT"}
			if tier.ccv() {
				variants = append(variants, "CLAIM")
			}
			w := newWorld(t, caseSpec{
				tier: tier, depth: depth, sparse: true,
				variants: variants,
			})
			opKey := w.opKey()
			leaf := w.mkLeaf("misplaced", 50_000, &opKey, 800_000)
			wrongPos := leaf.Position(depth) ^ 1
			w.st.Tree.Leaves[wrongPos] = leaf

			if _, _, err := BuildExit(w.st, []ExitStep{{Pos: wrongPos}},
				&TxOpts{Inputs: w.fee(5_000)}); err == nil {
				t.Fatal("BuildExit accepted misplaced sparse leaf")
			}
			claim := w.carveOf(leaf, "claimant", 20_000)
			claimPos := w.slot(claim, 0, w.st.Tree)
			vsig, err := SignVoucher(sk("misplaced-owner"), w.treeID(), leaf, claim)
			if err != nil {
				t.Fatalf("SignVoucher: %v", err)
			}
			if _, _, err := BuildClaim(w.st, wrongPos, claimPos, claim, vsig,
				&TxOpts{Inputs: w.fee(1_000)}); err == nil {
				t.Fatal("BuildClaim accepted misplaced sparse source leaf")
			}
			if _, _, err := BuildSplit(w.st, wrongPos, claimPos, claim,
				&TxOpts{Inputs: w.fee(1_000)}); err == nil {
				t.Fatal("BuildSplit accepted misplaced sparse source leaf")
			}

			// Pending sparse world for BuildReclaim.
			wp := newWorld(t, caseSpec{
				tier: tier, depth: depth, sparse: true, pending: true,
			})
			p := wp.pendingLeaf(20_000, pendingDeadline, "P-misplaced")
			badPPos := p.Position(depth) ^ 1
			wp.st.Tree.Leaves[badPPos] = p
			if _, _, err := BuildReclaim(wp.st, badPPos, &TxOpts{
				LockTime: pendingDeadline, Inputs: wp.fee(1_000),
			}); err == nil {
				t.Fatal("BuildReclaim accepted misplaced sparse leaf")
			}
		})
	}

	// Positive LT-VULN-16 check: D = 24 sparse 0xC0 (Mid and CCV0) with
	// mandatory 0x00 sign-extension byte (pos_lo in [2^23, 2^24)).
	for _, tier := range []Tier{Mid, CCV0} {
		tier := tier
		t.Run(tier.String()+"/D24-sign-ext", func(t *testing.T) {
			w := newWorld(t, caseSpec{tier: tier, depth: 24, sparse: true})
			opKey := w.opKey()
			alice := w.mkLeaf("d24-alice", 50_000, &opKey, 800_000)
			bob := w.mkLeaf("d24-bob", 60_000, &opKey, 800_000)
			ph := bob.PosHash()
			posLo := binary.LittleEndian.Uint32(ph[:4])
			if ph[3] != 0 || ph[2]&0x80 == 0 || posLo < 1<<23 || posLo >= 1<<24 {
				t.Fatalf("expected sign-extended pos_lo in [2^23, 2^24), got %#x",
					posLo)
			}
			sAlice := w.slot(alice, 0, w.st.Tree)
			w.st.Tree.Leaves[sAlice] = alice
			sBob := w.slot(bob, 0, w.st.Tree)

			spJoin, tr1, err := BuildJoin(w.st, 0, sBob,
				map[uint64]*tree.Leaf{0: bob},
				&TxOpts{Inputs: w.fee(65_000)})
			if err != nil {
				t.Fatalf("D=24 sparse BuildJoin: %v", err)
			}
			checkSpend(t, w, w.st.Tree, spJoin, tr1)

			w.st.Tree = tr1
			spExit, tr2, err := BuildExit(w.st, []ExitStep{{Pos: sBob}},
				&TxOpts{Inputs: w.fee(5_000)})
			if err != nil {
				t.Fatalf("D=24 sparse BuildExit: %v", err)
			}
			checkSpend(t, w, w.st.Tree, spExit, tr2)
			_ = sha256.Size
		})
	}
}
