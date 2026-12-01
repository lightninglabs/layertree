package txn

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/roasbeef/layertree/script"
	"github.com/roasbeef/layertree/tree"
)

// memFloors stands for the operator's database. It outlives the ledgers that
// use it, and fail makes the next Put fail.
type memFloors struct {
	records map[FloorKey]FloorRecord
	fail    error
}

func (m *memFloors) Load() (map[FloorKey]FloorRecord, error) {
	return maps.Clone(m.records), nil
}

func (m *memFloors) Put(key FloorKey, record FloorRecord) error {
	if m.fail != nil {
		return m.fail
	}
	m.records[key] = record
	return nil
}

func testLedger(t *testing.T) (*FloorLedger, *memFloors) {
	t.Helper()
	store := &memFloors{records: make(map[FloorKey]FloorRecord)}
	ledger, err := NewFloorLedger(store, testQuiet(t))
	if err != nil {
		t.Fatal(err)
	}
	return ledger, store
}

// mergeOptions is a merge-capable option set of each tier that has one, with
// every carve beside it.
func mergeOptions(op *btcec.PrivateKey) map[Tier]Options {
	key, id := xonly(op), suiteTreeID()
	exits, joins, heights := []int{1}, []int{0}, []int{1, 2}
	ccv := func(c0 bool) Options {
		return script.CCVTreeOptions{OperatorKey: key, TreeID: id,
			C0: c0, ExitKs: exits, JoinHeights: joins,
			Claim: true, ClaimX: true, Split: true, ClaimM: true,
			RewriteHeights: heights, RewriteX: true}
	}
	return map[Tier]Options{
		Full: script.FullTreeOptions{OperatorKey: key, TreeID: id,
			ExitKs: exits, JoinHeights: joins, Exact: true,
			Claim: true, ClaimX: true, Split: true, ClaimM: true,
			RewriteHeights: heights, RewriteX: true},
		Mid: script.MidTreeOptions{OperatorKey: key, TreeID: id,
			ExitKs: exits, JoinHeights: joins, Claim: true,
			ClaimX: true, Split: true, ClaimM: true,
			RewriteHeights: heights, RewriteX: true},
		CCV: ccv(false), CCV0: ccv(true),
	}
}

// replay is a pair, P at 2 holding 200,000 and L at 3 holding 50,000, with
// one voucher that lowers P to replayFloor.
type replay struct {
	*world
	p, l  *tree.Leaf
	vsig  []byte
	drawn uint64
}

const replayFloor = 150_000

func newReplay(t *testing.T, opts Options) *replay {
	t.Helper()
	op := sk("operator")
	st, err := NewTreeState(tree.New(4), opts, prevOutPoint(0))
	if err != nil {
		t.Fatal(err)
	}
	r, err := st.rules()
	if err != nil {
		t.Fatal(err)
	}
	w := &world{
		t: t, depth: 4, op: op, st: st, r: r,
		keys: []*btcec.PrivateKey{
			op, sk("rcpt-exit"), sk("operator-owner"),
		},
	}
	p, l := w.pendingPair(1, 200_000, 50_000)
	signer, _ := testLedger(t)
	vsig, err := signer.SignReplacementVoucher(
		sk("operator-owner"), w.treeID(), p, replayFloor, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	return &replay{world: w, p: p, l: l, vsig: vsig}
}

func (a *replay) confirm(s *Spend, next *tree.Tree, err error) error {
	if err != nil {
		return err
	}
	checkSpend(a.t, a.world, a.st.Tree, s, next)
	a.st.Tree = next
	return nil
}

func (a *replay) redeem() error {
	before := a.st.Tree.Leaves[2].Amount
	s, next, err := BuildMerge(a.st, 2, 3, replayFloor, a.vsig, nil,
		&TxOpts{Inputs: a.fee(600)})
	if err := a.confirm(s, next, err); err != nil {
		return err
	}
	a.drawn += before - a.st.Tree.Leaves[2].Amount
	return nil
}

func (a *replay) must(err error) {
	a.t.Helper()
	if err != nil {
		a.t.Fatal(err)
	}
}

func (a *replay) update(n *tree.Leaf) {
	a.t.Helper()
	s, next, err := BuildUpdate(a.st, 3, n,
		&TxOpts{Inputs: a.fee(200_000)})
	a.must(a.confirm(s, next, err))
}

// carveAndRestore is the recipient's own attack: it moves all but keep of L
// to another slot, then drains the rest into L's slot as L's old body. Only
// the recipient signs.
func (a *replay) carveAndRestore(how string, keep uint64) {
	a.t.Helper()
	keys := a.keys
	a.keys = []*btcec.PrivateKey{sk("rcpt-exit")}
	defer func() { a.keys = keys }()

	carve := func(pos uint64, claim *tree.Leaf) {
		opts := &TxOpts{Inputs: a.fee(600)}
		if how == "SPLIT" {
			s, next, err := BuildSplit(a.st, 3, pos, claim, opts)
			a.must(a.confirm(s, next, err))
			return
		}
		vsig, err := SignVoucher(sk("rcpt-exit"), a.treeID(),
			a.st.Tree.Leaves[3], claim)
		a.must(err)
		build := BuildClaim
		if how == "CLAIM_X" {
			build = BuildClaimX
		}
		s, next, err := build(a.st, 3, pos, claim, vsig, opts)
		a.must(a.confirm(s, next, err))
	}
	aside := withAmountSeq(a.l, a.st.Tree.Leaves[3].Amount-keep, 0)
	aside.Nonce += 9
	carve(9, aside)
	carve(3, withAmountSeq(a.l, keep, 0))
}

// TestMergeVoucherPaysWhatWasSigned lowers, moves, restores and replaces the
// target by every route there is, before and after the redemption, with no
// ledger anywhere. The voucher must pay exactly 50,000 once, and nothing
// after that. Under the target-level rule each of these overpaid.
func TestMergeVoucherPaysWhatWasSigned(t *testing.T) {
	routes := map[string]func(a *replay){
		"nothing": func(a *replay) {},
		"two co-signed writes": func(a *replay) {
			a.update(withAmountSeq(a.l, 40_000, 1))
			a.update(withAmountSeq(a.l, 41_000, 0))
		},
		"a decrease at the same seq": func(a *replay) {
			a.update(withAmountSeq(a.l, 40_000, 0))
		},
		"through SEQ_FINAL": func(a *replay) {
			final := a.r.tier.SeqFinal()
			a.update(withAmountSeq(a.l, 40_000, final))
			a.update(withAmountSeq(a.l, 41_000, 0))
		},
		"exit and rejoin": func(a *replay) {
			s, next, err := BuildExit(a.st, []ExitStep{{Pos: 3}},
				&TxOpts{Inputs: a.fee(600)})
			a.must(a.confirm(s, next, err))
			s, next, err = BuildJoin(a.st, 0, 3,
				map[uint64]*tree.Leaf{
					0: withAmountSeq(a.l, 41_000, 0),
				}, &TxOpts{Inputs: a.fee(200_000)})
			a.must(a.confirm(s, next, err))
		},
		"another body": func(a *replay) {
			other := withAmountSeq(a.l, 30_000, 4)
			other.Nonce += 5
			other.EvictAfter += 1_000
			a.update(other)
		},
		"SPLIT alone":   func(a *replay) { a.carveAndRestore("SPLIT", 10_000) },
		"CLAIM alone":   func(a *replay) { a.carveAndRestore("CLAIM", 10_000) },
		"CLAIM_X alone": func(a *replay) { a.carveAndRestore("CLAIM_X", 10_000) },
	}
	for tier, opts := range mergeOptions(sk("operator")) {
		for name, route := range routes {
			t.Run(tier.String()+"/"+name+"/after", func(t *testing.T) {
				a := newReplay(t, opts)
				a.must(a.redeem())
				route(a)
				if a.redeem() == nil || a.drawn != 50_000 {
					t.Fatalf("drew %d in all", a.drawn)
				}
			})
			t.Run(tier.String()+"/"+name+"/before", func(t *testing.T) {
				a := newReplay(t, opts)
				route(a)
				a.must(a.redeem())
				if a.redeem() == nil || a.drawn != 50_000 {
					t.Fatalf("drew %d in all", a.drawn)
				}
			})
		}
	}
}

// TestFloorLedger covers what a level on the source leaves to the operator:
// the money a voucher would pay out is whatever the operator itself adds.
func TestFloorLedger(t *testing.T) {
	signer := sk("operator-owner")
	for tier, opts := range mergeOptions(sk("operator")) {
		t.Run(tier.String(), func(t *testing.T) {
			raise := func(a *replay, amount uint64, seq uint32) error {
				_, _, err := BuildUpdate(a.st, 2,
					withAmountSeq(a.p, amount, seq),
					&TxOpts{Inputs: a.fee(500_000)})
				return err
			}
			sign := func(a *replay) error {
				_, err := a.st.Ledger.SignReplacementVoucher(
					signer, a.treeID(), a.p, replayFloor, nil,
				)
				return err
			}

			// Without the ledger, a top-up after the voucher is paid out.
			a := newReplay(t, opts)
			s, next, err := BuildUpdate(a.st, 2,
				withAmountSeq(a.p, 230_000, 0),
				&TxOpts{Inputs: a.fee(500_000)})
			a.must(a.confirm(s, next, err))
			a.must(a.redeem())
			if a.drawn != 80_000 {
				t.Fatalf("drew %d, want 80000", a.drawn)
			}

			// Voucher first: every way to add value under the body is
			// refused, and still is after a restart.
			a = newReplay(t, opts)
			ledger, store := testLedger(t)
			a.st.Ledger = ledger
			a.must(sign(a))
			a.st.Ledger, err = NewFloorLedger(store, testQuiet(t))
			a.must(err)
			if err := raise(a, 200_001, 0); !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("UPDATE raise = %v", err)
			}
			_, _, err = BuildRewrite(a.st, 1, 1, map[uint64]*tree.Leaf{
				0: withAmountSeq(a.p, 200_001, 0), 1: a.l,
			}, true, &TxOpts{Inputs: a.fee(500_000)})
			if !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("REWRITE raise = %v", err)
			}
			_, _, err = BuildRewrite(a.st, 1, 1, map[uint64]*tree.Leaf{
				0: a.l, 1: a.p,
			}, true, &TxOpts{Inputs: a.fee(500_000)})
			if !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("move = %v", err)
			}
			again := map[uint64]*tree.Leaf{0: a.p}
			_, _, err = BuildJoin(a.st, 0, 8, again,
				&TxOpts{Inputs: a.fee(500_000)})
			if !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("JOIN of the same body = %v", err)
			}
			_, _, err = BuildJoinK(a.st, []PlacedLeaf{
				{Pos: 8, Leaf: a.p},
				{Pos: 9, Leaf: a.mkLeaf("carol", 5_000, nil, 0)},
			}, &TxOpts{Inputs: a.fee(500_000)})
			if !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("JOINK of the same body = %v", err)
			}

			// What it must not refuse.
			a.must(raise(a, 190_000, 0))

			// Replacement vouchers: the write to the new body is built
			// first, and cannot be built again once they are signed.
			a.must(raise(a, 400_000, 1))
			a.p = withAmountSeq(a.p, 400_000, 1)
			a.must(sign(a))
			a.p = withAmountSeq(a.p, 200_000, 0)
			if err := raise(a, 400_000, 1); !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("write to a body with vouchers = %v", err)
			}

			// Raise first, confirmed or not: no voucher for the body,
			// and a new body is free of it.
			a = newReplay(t, opts)
			ledger, store = testLedger(t)
			a.st.Ledger = ledger
			a.must(raise(a, 230_000, 0))
			a.st.Ledger, err = NewFloorLedger(store, testQuiet(t))
			a.must(err)
			if err := sign(a); !errors.Is(err, ErrRaiseSigned) {
				t.Fatalf("voucher after a raise = %v", err)
			}
			a.p.Seq++
			a.must(sign(a))
		})
	}
}

// TestFloorLedgerStore checks that nothing is signed or approved unless its
// record was written, and that a refused write records nothing.
func TestFloorLedgerStore(t *testing.T) {
	id := suiteTreeID()
	key := sk("operator-owner")
	p := &tree.Leaf{Amount: 1_000, OwnerKey: xonly(key), Nonce: 1}
	q := &tree.Leaf{Amount: 1_000, OwnerKey: xonly(key), Nonce: 2}
	at := func(leaves ...*tree.Leaf) *tree.Tree {
		tr := tree.New(2)
		for i, l := range leaves {
			tr.Leaves[uint64(i)] = l
		}
		return tr
	}
	up := func(l *tree.Leaf) *tree.Leaf {
		return withAmountSeq(l, l.Amount+1, l.Seq)
	}

	if _, err := NewFloorLedger(nil, testQuiet(t)); err == nil {
		t.Fatal("a ledger with no store")
	}
	ledger, store := testLedger(t)
	store.fail = errors.New("disk full")
	sig, err := ledger.SignReplacementVoucher(key, id, p, 500, nil)
	if !errors.Is(err, store.fail) || sig != nil {
		t.Fatalf("signed without a record: %v", err)
	}
	err = ledger.approve(rules{treeID: id}, prevOutPoint(0), at(p), at(up(p)))
	if !errors.Is(err, store.fail) {
		t.Fatalf("approved without a record: %v", err)
	}
	store.fail = nil

	for _, floor := range []uint64{1_000, 1_001} {
		_, err := ledger.SignReplacementVoucher(key, id, p, floor, nil)
		if err == nil {
			t.Fatalf("signed a level of %d on 1000", floor)
		}
	}
	for _, floor := range []uint64{600, 0, 800} {
		_, err := ledger.SignReplacementVoucher(key, id, p, floor, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	got := store.records[floorKey(id, p)]
	if got != (FloorRecord{Floor: true}) {
		t.Fatalf("record %+v", got)
	}

	// q's raise is in the same refused write as p's, so it leaves nothing.
	err = ledger.approve(rules{treeID: id}, prevOutPoint(0), at(p, q), at(up(p), up(q)))
	if !errors.Is(err, ErrFloorSigned) {
		t.Fatalf("mixed write = %v", err)
	}
	if _, err := ledger.SignReplacementVoucher(key, id, q, 1, nil); err != nil {
		t.Fatalf("a refused raise was recorded: %v", err)
	}

	// Another lineage's body is another body.
	other := id
	other[0]++
	if err := ledger.approve(rules{treeID: other}, prevOutPoint(0), at(p), at(up(p))); err != nil {
		t.Fatalf("raise in another lineage: %v", err)
	}
}

// TestFloorLedgerCarve checks that a carve cannot bring back a body with a
// signed level. The operator can carve its own leaf without co-signing
// anything, so the checks on co-signed writes do not see it.
func TestFloorLedgerCarve(t *testing.T) {
	signer := sk("operator-owner")
	for tier, opts := range mergeOptions(sk("operator")) {
		t.Run(tier.String(), func(t *testing.T) {
			carve := func(a *replay, claim *tree.Leaf) error {
				_, _, err := BuildSplit(a.st, 3, 8, claim,
					&TxOpts{Inputs: a.fee(500_000)})
				return err
			}

			a := newReplay(t, opts)
			a.st.Ledger, _ = testLedger(t)
			claim := *a.p
			claim.Amount = 10_000
			claim.Nonce += 50
			claim.EvictorKey = a.l.EvictorKey
			claim.EvictAfter = a.l.EvictAfter
			a.must(carve(a, &claim))

			_, err := a.st.Ledger.SignReplacementVoucher(
				signer, a.treeID(), &claim, 0, nil,
			)
			a.must(err)
			if err := carve(a, &claim); !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("carve to a body with a level = %v", err)
			}
			claim.Nonce++
			a.must(carve(a, &claim))
		})
	}
}

// carveReplay is P with its voucher, x, another of the operator's leaves,
// and l2, another of the recipient's, whose sibling slot 8 is empty.
func carveReplay(t *testing.T, opts Options) (a *replay, x, l2 *tree.Leaf) {
	a = newReplay(t, opts)
	source, target := *a.p, *a.l
	source.Amount, source.Nonce = 300_000, source.Nonce+1
	target.Nonce++
	a.st.Tree.Leaves[6], a.st.Tree.Leaves[9] = &source, &target
	return a, &source, &target
}

// TestCarveVoucherReplaysMerge puts a second leaf with P's body beside
// another of the recipient's leaves, through a carve voucher the operator
// signed itself. With SignVoucher, which keeps no record, the merge voucher
// then pays twice, and it makes no difference which was signed first. The
// ledger must refuse to sign the second of the two.
func TestCarveVoucherReplaysMerge(t *testing.T) {
	signer := sk("operator-owner")
	hash := [32]byte{1}
	for tier, opts := range mergeOptions(sk("operator")) {
		t.Run(tier.String()+"/without the record", func(t *testing.T) {
			a, x, l2 := carveReplay(t, opts)
			carve, err := SignVoucher(signer, a.treeID(), x, a.p)
			a.must(err)

			// The redeemer does not have the operator's ledger.
			a.must(a.redeem())
			s, next, err := BuildClaim(a.st, 6, 8, a.p, carve,
				&TxOpts{Inputs: a.fee(600)})
			a.must(a.confirm(s, next, err))
			s, next, err = BuildMerge(a.st, 8, 9, replayFloor, a.vsig,
				nil, &TxOpts{Inputs: a.fee(600)})
			a.must(a.confirm(s, next, err))
			second := a.st.Tree.Leaves[9].Amount - l2.Amount
			if a.drawn != 50_000 || second != 50_000 {
				t.Fatalf("drew %d and %d", a.drawn, second)
			}
		})

		for _, ph := range []*[32]byte{nil, &hash} {
			name := tier.String() + "/plain"
			if ph != nil {
				name = tier.String() + "/hash-locked"
			}
			t.Run(name, func(t *testing.T) {
				a, x, _ := carveReplay(t, opts)
				merge := func(l *FloorLedger) error {
					_, err := l.SignReplacementVoucher(signer, a.treeID(),
						a.p, replayFloor, ph)
					return err
				}

				// A leaf at another seq can be carved up to P's, so
				// it is refused too, and both survive a restart.
				for _, seq := range []uint32{a.p.Seq, a.p.Seq + 1} {
					claim := withAmountSeq(a.p, 100_000, seq)
					carve := func(l *FloorLedger) error {
						_, err := l.SignCarveVoucher(signer,
							a.treeID(), x, claim, ph)
						return err
					}

					ledger, store := testLedger(t)
					a.must(merge(ledger))
					ledger, err := NewFloorLedger(store, testQuiet(t))
					a.must(err)
					if err := carve(ledger); !errors.Is(err, ErrLeafReused) {
						t.Fatalf("carve after merge = %v", err)
					}

					ledger, store = testLedger(t)
					a.must(carve(ledger))
					ledger, err = NewFloorLedger(store, testQuiet(t))
					a.must(err)
					if err := merge(ledger); !errors.Is(err, ErrCarveSigned) {
						t.Fatalf("merge after carve = %v", err)
					}

					// A refusal records nothing, so the claim can
					// still be signed for when its source changes
					// (9.6), and P can be given a new nonce.
					x.Seq++
					a.must(carve(ledger))
					a.p.Nonce += 7
					a.must(merge(ledger))
					a.p.Nonce -= 7
				}
			})
		}
	}
}

// TestCarveVoucherSignature checks that the ledger signs what SignVoucher
// and SignVoucherH sign, and only once its record is written.
func TestCarveVoucherSignature(t *testing.T) {
	key, id, hash := sk("operator-owner"), suiteTreeID(), [32]byte{1}
	src := &tree.Leaf{Amount: 2_000, OwnerKey: xonly(key), Nonce: 1}
	claim := &tree.Leaf{Amount: 1_000, OwnerKey: xonly(key), Nonce: 2}

	ledger, store := testLedger(t)
	store.fail = errors.New("disk full")
	for _, ph := range []*[32]byte{nil, &hash} {
		sig, err := ledger.SignCarveVoucher(key, id, src, claim, ph)
		if !errors.Is(err, store.fail) || sig != nil {
			t.Fatalf("signed without a record: %v", err)
		}
	}
	store.fail = nil

	sig, err := ledger.SignCarveVoucher(key, id, src, claim, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := tree.VoucherMsg(id, src, claim)
	if err := VerifySchnorr(src.OwnerKey, msg[:], sig); err != nil {
		t.Fatal(err)
	}
	sig, err = ledger.SignCarveVoucher(key, id, src, claim, &hash)
	if err != nil {
		t.Fatal(err)
	}
	msg = tree.VoucherHMsg(id, src, claim, hash)
	if err := VerifySchnorr(src.OwnerKey, msg[:], sig); err != nil {
		t.Fatal(err)
	}

	// Another lineage's leaf is another leaf.
	id[0]++
	if _, err := ledger.SignReplacementVoucher(key, id, claim, 1, nil); err != nil {
		t.Fatal(err)
	}
}

// TestCarveVoucherRace signs both kinds of voucher at once. Only one kind
// may ever be signed.
func TestCarveVoucherRace(t *testing.T) {
	key, id := sk("operator-owner"), suiteTreeID()
	src := &tree.Leaf{Amount: 2_000, OwnerKey: xonly(key), Nonce: 1}
	for nonce := uint32(2); nonce < 34; nonce++ {
		ledger, _ := testLedger(t)
		p := &tree.Leaf{Amount: 1_000, OwnerKey: xonly(key), Nonce: nonce}
		carved := make(chan error)
		go func() {
			_, err := ledger.SignCarveVoucher(key, id, src, p, nil)
			carved <- err
		}()
		_, err := ledger.SignReplacementVoucher(key, id, p, 1, nil)
		if carveErr := <-carved; (err == nil) == (carveErr == nil) {
			t.Fatalf("merge = %v, carve = %v", err, carveErr)
		}
	}
}

// TestFloorLedgerNewLeaf checks that a new leaf needs its own owner key and
// nonce: no other leaf has them now, and no leaf with a voucher has had them.
// A leaf that is already in the tree may keep its own.
func TestFloorLedgerNewLeaf(t *testing.T) {
	signer := sk("operator-owner")
	for tier, opts := range mergeOptions(sk("operator")) {
		t.Run(tier.String(), func(t *testing.T) {
			a, _, _ := carveReplay(t, opts)
			fees := func() *TxOpts {
				return &TxOpts{Inputs: a.fee(500_000)}
			}
			routes := map[string]func(leaf *tree.Leaf) error{
				"JOIN": func(leaf *tree.Leaf) error {
					_, _, err := BuildJoin(a.st, 0, 8,
						map[uint64]*tree.Leaf{0: leaf}, fees())
					return err
				},
				"SPLIT": func(leaf *tree.Leaf) error {
					_, _, err := BuildSplit(a.st, 6, 8, leaf, fees())
					return err
				},
				"UPDATE": func(leaf *tree.Leaf) error {
					_, _, err := BuildUpdate(a.st, 6, leaf, fees())
					return err
				},
			}
			for name, route := range routes {
				a.st.Ledger, _ = testLedger(t)
				a.st.Tree.Leaves[2] = a.p
				again := withAmountSeq(a.p, 100_000, a.p.Seq+1)

				// P is still there, and no voucher has been signed.
				if err := route(again); !errors.Is(err, ErrLeafReused) {
					t.Fatalf("%s beside P = %v", name, err)
				}

				// P has gone, and there is no voucher either.
				delete(a.st.Tree.Leaves, 2)
				if err := route(again); err != nil {
					t.Fatalf("%s with no voucher = %v", name, err)
				}

				// P has gone, but a voucher over it has been signed.
				_, err := a.st.Ledger.SignReplacementVoucher(signer,
					a.treeID(), a.p, replayFloor, nil)
				a.must(err)
				if err := route(again); !errors.Is(err, ErrLeafReused) {
					t.Fatalf("%s after a voucher = %v", name, err)
				}
				again.Nonce += 7
				if err := route(again); err != nil {
					t.Fatalf("%s with a new nonce = %v", name, err)
				}
			}

			// A change to P itself keeps its nonce.
			a.st.Tree.Leaves[2] = a.p
			_, _, err := BuildUpdate(a.st, 2,
				withAmountSeq(a.p, 250_000, a.p.Seq+1), fees())
			a.must(err)
		})
	}
}

// TestCarveResidualRevivesMerge covers what a carve leaves of its source,
// which has the next seq, so a carve can take P to a body with a voucher.
// First, with no ledger, it shows the two ways that overpaid 50,000. Then it
// checks that the ledger allows the carve or the voucher, whichever came
// first.
func TestCarveResidualRevivesMerge(t *testing.T) {
	signer := sk("operator-owner")
	hash := [32]byte{1}
	for tier, opts := range mergeOptions(sk("operator")) {
		// carveAndMerge carves amount out of P with a voucher, then
		// redeems a level over the body that leaves, and returns what
		// the level paid.
		carveAndMerge := func(a *replay, amount, level uint64,
			vsig []byte) uint64 {

			src, claim := a.st.Tree.Leaves[2], *a.p
			claim.Amount, claim.Nonce = amount, claim.Nonce+9
			carve, err := SignVoucher(signer, a.treeID(), src, &claim)
			a.must(err)
			s, next, err := BuildClaim(a.st, 2, 8, &claim, carve,
				&TxOpts{Inputs: a.fee(600)})
			a.must(a.confirm(s, next, err))

			before := a.st.Tree.Leaves[3].Amount
			s, next, err = BuildMerge(a.st, 2, 3, level, vsig, nil,
				&TxOpts{Inputs: a.fee(600)})
			a.must(a.confirm(s, next, err))
			return a.st.Tree.Leaves[3].Amount - before
		}

		t.Run(tier.String()+"/pending decrease", func(t *testing.T) {
			// 50,000 has been released. The replacement voucher is
			// for a write of P to 120,000 that never confirms.
			a := newReplay(t, opts)
			after := withAmountSeq(a.p, 120_000, a.p.Seq+1)
			vsig, err := mergeVoucher(a.world, after, 70_000, nil)
			a.must(err)
			if paid := carveAndMerge(a, 10_000, 70_000, vsig); paid != 120_000 {
				t.Fatalf("paid %d", paid)
			}
		})

		t.Run(tier.String()+"/seq lowered", func(t *testing.T) {
			// The voucher over seq 1 has paid its 50,000. Then P
			// goes back to seq 0 with more value.
			a := newReplay(t, opts)
			next := withAmountSeq(a.p, 200_000, a.p.Seq+1)
			vsig, err := mergeVoucher(a.world, next, replayFloor, nil)
			a.must(err)
			a.st.Tree.Leaves[2] = withAmountSeq(a.p, 260_000, a.p.Seq)
			paid := carveAndMerge(a, 60_000, replayFloor, vsig)
			if paid != 50_000 {
				t.Fatalf("paid %d more", paid)
			}
		})

		for _, how := range []string{"plain", "hash-locked", "SPLIT"} {
			t.Run(tier.String()+"/"+how, func(t *testing.T) {
				a := newReplay(t, opts)
				claim, left := *a.p, *a.p
				claim.Amount, claim.Nonce = 10_000, claim.Nonce+9
				left.Amount, left.Seq = 120_000, left.Seq+1
				carve := func(l *FloorLedger) error {
					if how == "SPLIT" {
						a.st.Ledger = l
						_, _, err := BuildSplit(a.st, 2, 8, &claim,
							&TxOpts{Inputs: a.fee(600)})
						return err
					}
					var ph *[32]byte
					if how == "hash-locked" {
						ph = &hash
					}
					_, err := l.SignCarveVoucher(signer, a.treeID(),
						a.p, &claim, ph)
					return err
				}
				level := func(l *FloorLedger, leaf *tree.Leaf) error {
					_, err := l.SignReplacementVoucher(signer, a.treeID(),
						leaf, 70_000, nil)
					return err
				}

				ledger, store := testLedger(t)
				a.must(level(ledger, &left))
				ledger, err := NewFloorLedger(store, testQuiet(t))
				a.must(err)
				if err := carve(ledger); !errors.Is(err, ErrFloorSigned) {
					t.Fatalf("carve after merge = %v", err)
				}

				// A refused carve leaves no record of its claim leaf. A
				// body has no amount, so this is the claim leaf's body.
				a.must(level(ledger,
					withAmountSeq(&claim, 100_000, claim.Seq)))

				ledger, store = testLedger(t)
				a.must(carve(ledger))
				ledger, err = NewFloorLedger(store, testQuiet(t))
				a.must(err)
				err = level(ledger, &left)
				if !errors.Is(err, ErrCarveSigned) {
					t.Fatalf("merge after carve = %v", err)
				}

				// P as it stands can have both, and so can any
				// later body the carve does not leave.
				a.must(level(ledger, a.p))
				a.must(carve(ledger))
				left.Nonce += 7
				a.must(level(ledger, &left))
			})
		}
	}
}

// TestCarveNeedsNewPair checks that a carve cannot drain a leaf and give its
// owner key and nonce to the claim leaf. A pending write could give the same
// body another amount. It also checks that a bad voucher records nothing.
func TestCarveNeedsNewPair(t *testing.T) {
	for tier, opts := range mergeOptions(sk("operator")) {
		t.Run(tier.String(), func(t *testing.T) {
			a := newReplay(t, opts)
			ledger, store := testLedger(t)
			a.st.Ledger = ledger
			claim := withAmountSeq(a.p, a.p.Amount, a.p.Seq+1)
			_, _, err := BuildSplit(a.st, 2, 2, claim,
				&TxOpts{Inputs: a.fee(600)})
			if !errors.Is(err, ErrLeafReused) {
				t.Fatalf("drain to the same pair = %v", err)
			}

			claim.Nonce++
			claim.Amount = 10_000
			_, _, err = BuildClaim(a.st, 2, 8, claim, make([]byte, 64),
				&TxOpts{Inputs: a.fee(600)})
			if err == nil || !strings.HasPrefix(err.Error(), "txn: voucher:") ||
				len(store.records) != 0 {

				t.Fatalf("%v, %d records", err, len(store.records))
			}

			claim.Amount = a.p.Amount
			_, next, err := BuildSplit(a.st, 2, 2, claim,
				&TxOpts{Inputs: a.fee(600)})
			a.must(err)

			// A drain leaves nothing of its source, so it records
			// only the version that creates the claim leaf.
			want := map[FloorKey]FloorRecord{
				floorKey(a.treeID(), claim): {
					Version: stepVersion(a.st.OutPoint, next),
				},
			}
			if !maps.Equal(store.records, want) {
				t.Fatalf("drain recorded %v, want %v", store.records,
					want)
			}
		})
	}
}

// TestReplacementNeedsOneVersion builds two versions of a write that give
// the new body the same amount, one before a merge and one after it. A level
// computed from the first pays 50,000 too much after the second confirms.
// The ledger must refuse the voucher after both are built, and the second
// build after the voucher, also after a restart.
func TestReplacementNeedsOneVersion(t *testing.T) {
	signer := sk("operator-owner")
	for tier, opts := range mergeOptions(sk("operator")) {
		// start has two payments of 50,000 released. a.vsig pays the
		// first. The write keeps P at 200,000 under a new body, so the
		// right level is 100,000 before that merge and 150,000 after it.
		start := func(t *testing.T) (*replay, *tree.Leaf) {
			a := newReplay(t, opts)
			return a, withAmountSeq(a.p, 200_000, 1)
		}
		build := func(a *replay, next *tree.Leaf, fee int64) (*Spend,
			*tree.Tree, error) {

			return BuildUpdate(a.st, 2, next,
				&TxOpts{Inputs: a.fee(fee)})
		}

		t.Run(tier.String()+"/attack", func(t *testing.T) {
			a, next := start(t)
			before := a.l.Amount
			vsig, err := mergeVoucher(a.world, next, 100_000, nil)
			a.must(err)
			a.must(a.redeem())
			s, nt, err := build(a, next, 200_000)
			a.must(a.confirm(s, nt, err))
			s, nt, err = BuildMerge(a.st, 2, 3, 100_000, vsig, nil,
				&TxOpts{Inputs: a.fee(600)})
			a.must(a.confirm(s, nt, err))
			if paid := a.st.Tree.Leaves[3].Amount - before; paid != 150_000 {
				t.Fatalf("paid %d", paid)
			}
		})

		t.Run(tier.String()+"/ledger", func(t *testing.T) {
			a, next := start(t)
			chain := newTestChain()
			quiet, _ := newQuiet(t, chain)
			store := &memFloors{records: make(map[FloorKey]FloorRecord)}
			restart := func() {
				var err error
				a.st.Ledger, err = NewFloorLedger(store, quiet)
				a.must(err)
			}
			voucher := func(leaf *tree.Leaf) error {
				_, err := a.st.Ledger.SignReplacementVoucher(signer,
					a.treeID(), leaf, 100_000, nil)
				return err
			}

			// Another fee is the same version.
			restart()
			_, _, err := build(a, next, 200_000)
			a.must(err)
			restart()
			_, _, err = build(a, next, 210_000)
			a.must(err)
			a.must(voucher(next))

			// Version 2 cannot be built once version 1 has a voucher.
			old := a.st.Tree
			a.must(a.redeem())
			restart()
			_, _, err = build(a, next, 200_000)
			if !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("version 2 after the voucher = %v", err)
			}

			// And version 1 cannot have one once version 2 is built.
			a.st.Tree = old
			next = withAmountSeq(a.p, 200_000, 2)
			_, _, err = build(a, next, 200_000)
			a.must(err)
			merged := old.Clone()
			merged.Leaves[2] = withAmountSeq(a.p, replayFloor, 0)
			merged.Leaves[3] = withAmountSeq(a.l, 100_000, 0)
			a.st.Tree, a.st.OutPoint = merged, prevOutPoint(8)
			restart()
			_, _, err = build(a, next, 200_000)
			a.must(err)
			restart()
			if err := voucher(next); !errors.Is(err, ErrAmbiguous) {
				t.Fatalf("voucher after two versions = %v", err)
			}

			// A new payment is fine once only one can be on the chain.
			src := Source{a.treeID(), next, prevOutPoint(9)}
			chain.spend(prevOutPoint(0), prevOutPoint(8))
			chain.spend(prevOutPoint(8), prevOutPoint(9))
			_, err = a.st.Ledger.SignPaymentVoucher(signer, src,
				100_000, nil)
			a.must(err)

			// A body built once is not affected.
			next = withAmountSeq(a.p, 200_000, 3)
			_, _, err = build(a, next, 200_000)
			a.must(err)
			a.must(voucher(next))
		})

		// Each of these differs from the first version in only one way.
		for name, change := range map[string]func(a *replay,
			next *tree.Leaf) error{

			"output": func(a *replay, next *tree.Leaf) error {
				a.st.OutPoint = prevOutPoint(8)
				_, _, err := build(a, next, 200_000)
				return err
			},
			"output txid": func(a *replay, next *tree.Leaf) error {
				a.st.OutPoint.Hash[0] ^= 1
				_, _, err := build(a, next, 200_000)
				return err
			},
			"output index": func(a *replay, next *tree.Leaf) error {
				a.st.OutPoint.Index++
				_, _, err := build(a, next, 200_000)
				return err
			},
			"amount": func(a *replay, next *tree.Leaf) error {
				_, _, err := build(a, withAmountSeq(next, 210_000, 1),
					210_000)
				return err
			},
			"another leaf": func(a *replay, next *tree.Leaf) error {
				_, _, err := BuildRewrite(a.st, 1, 1,
					map[uint64]*tree.Leaf{
						0: next, 1: withAmountSeq(a.l, 50_000, 1),
					}, true, &TxOpts{Inputs: a.fee(200_000)})
				return err
			},
		} {
			t.Run(tier.String()+"/"+name, func(t *testing.T) {
				a, next := start(t)
				a.st.Ledger, _ = testLedger(t)
				_, _, err := build(a, next, 200_000)
				a.must(err)
				a.must(change(a, next))
				_, err = a.st.Ledger.SignReplacementVoucher(signer,
					a.treeID(), next, 100_000, nil)
				if !errors.Is(err, ErrAmbiguous) {
					t.Fatalf("voucher = %v", err)
				}
			})
		}
	}
}

// TestReplacementNeedsOneAmount covers two more ways for a body to hold
// another amount than its level was computed from: a decrease under the same
// body, and a SPLIT and a write that create the same body. Each pays 150,000
// when 100,000 is owed. The ledger must refuse the voucher whichever comes
// first, also after a restart.
func TestReplacementNeedsOneAmount(t *testing.T) {
	signer := sk("operator-owner")
	for tier, opts := range mergeOptions(sk("operator")) {
		lower := func(a *replay) (*Spend, *tree.Tree, error) {
			return BuildUpdate(a.st, 2, withAmountSeq(a.p, 150_000, 0),
				&TxOpts{Inputs: a.fee(600)})
		}
		created := func(a *replay, amount uint64) *tree.Leaf {
			c := *a.p
			c.Amount, c.Nonce = amount, c.Nonce+1
			return &c
		}
		split := func(a *replay) (*Spend, *tree.Tree, error) {
			return BuildSplit(a.st, 2, 2, created(a, 200_000),
				&TxOpts{Inputs: a.fee(600)})
		}
		write := func(a *replay) (*Spend, *tree.Tree, error) {
			return BuildUpdate(a.st, 2, created(a, 150_000),
				&TxOpts{Inputs: a.fee(600)})
		}

		// overpay redeems a level computed from 150,000 while the body
		// holds 200,000.
		overpay := func(t *testing.T, a *replay, vsig []byte) {
			s, next, err := BuildMerge(a.st, 2, 3, 50_000, vsig, nil,
				&TxOpts{Inputs: a.fee(600)})
			a.must(a.confirm(s, next, err))
			paid := a.st.Tree.Leaves[3].Amount - a.l.Amount
			if paid != 150_000 {
				t.Fatalf("paid %d", paid)
			}
		}
		t.Run(tier.String()+"/lowered attack", func(t *testing.T) {
			a := newReplay(t, opts)
			_, _, err := lower(a)
			a.must(err)
			vsig, err := mergeVoucher(a.world,
				withAmountSeq(a.p, 150_000, 0), 50_000, nil)
			a.must(err)
			overpay(t, a, vsig)
		})
		t.Run(tier.String()+"/split attack", func(t *testing.T) {
			a := newReplay(t, opts)
			vsig, err := mergeVoucher(a.world, created(a, 150_000),
				50_000, nil)
			a.must(err)
			s, next, err := split(a)
			a.must(a.confirm(s, next, err))
			overpay(t, a, vsig)
		})

		type step func(a *replay) (*Spend, *tree.Tree, error)
		for name, c := range map[string]struct {
			steps []step
			leaf  func(a *replay) *tree.Leaf
			want  error
		}{
			"lowered": {[]step{lower}, func(a *replay) *tree.Leaf {
				return a.p
			}, ErrAmbiguous},
			"split, write": {[]step{split, write},
				func(a *replay) *tree.Leaf {
					return created(a, 150_000)
				}, ErrAmbiguous},
			"write, split": {[]step{write, split},
				func(a *replay) *tree.Leaf {
					return created(a, 150_000)
				}, ErrAmbiguous},
			"split": {[]step{split, split},
				func(a *replay) *tree.Leaf {
					return created(a, 200_000)
				}, nil},
			"write": {[]step{write, write},
				func(a *replay) *tree.Leaf {
					return created(a, 150_000)
				}, nil},
		} {
			t.Run(tier.String()+"/"+name, func(t *testing.T) {
				a := newReplay(t, opts)
				chain := newTestChain(prevOutPoint(9))
				quiet, _ := newQuiet(t, chain)
				store := &memFloors{
					records: make(map[FloorKey]FloorRecord),
				}
				for _, build := range append(c.steps, nil) {
					var err error
					a.st.Ledger, err = NewFloorLedger(store, quiet)
					a.must(err)
					if build != nil {
						_, _, err = build(a)
						a.must(err)
					}
				}
				leaf := c.leaf(a)
				_, err := a.st.Ledger.SignReplacementVoucher(signer,
					a.treeID(), leaf, 50_000, nil)
				if !errors.Is(err, c.want) {
					t.Fatalf("voucher = %v, want %v", err, c.want)
				}

				// A new payment is fine once the rest has settled.
				chain.spend(a.st.OutPoint, prevOutPoint(8))
				_, err = a.st.Ledger.SignPaymentVoucher(signer,
					Source{a.treeID(), leaf, prevOutPoint(9)},
					50_000, nil)
				a.must(err)
			})
		}

		t.Run(tier.String()+"/voucher first", func(t *testing.T) {
			a := newReplay(t, opts)
			a.st.Ledger, _ = testLedger(t)
			_, _, err := write(a)
			a.must(err)
			_, err = a.st.Ledger.SignReplacementVoucher(signer,
				a.treeID(), created(a, 150_000), 50_000, nil)
			a.must(err)
			if _, _, err := split(a); !errors.Is(err, ErrFloorSigned) {
				t.Fatalf("split after the voucher = %v", err)
			}
		})
	}
}

// TestFloorLedgerSameBody has one step raise one leaf and lower another that
// has the same body. Both records must be kept, whatever order they are
// visited in. A transfer must leave its source's body alone.
func TestFloorLedgerSameBody(t *testing.T) {
	id := suiteTreeID()
	reclaim := [32]byte{7}
	p := &tree.Leaf{OwnerKey: [32]byte{1}, Amount: 1_000, Nonce: 1}
	key := floorKey(id, p)
	for i := 0; i < 50; i++ {
		ledger, _ := testLedger(t)
		cur, next := tree.New(3), tree.New(3)
		cur.Leaves[1], cur.Leaves[4] = p, withAmountSeq(p, 2_000, 0)
		next.Leaves[1] = withAmountSeq(p, 1_500, 0)
		next.Leaves[4] = withAmountSeq(p, 1_500, 0)
		err := ledger.approve(rules{treeID: id}, prevOutPoint(0), cur, next)
		if err != nil {
			t.Fatal(err)
		}
		if r := ledger.records[key]; !r.Raised || !r.Ambiguous {
			t.Fatalf("record = %+v", r)
		}
	}

	src, tgt := *p, *p
	src.EvictorKey, tgt.Nonce = reclaim, 2
	cur, next := tree.New(3), tree.New(3)
	cur.Leaves[2], cur.Leaves[3] = &src, &tgt
	next.Leaves[2] = withAmountSeq(&src, 600, 0)
	next.Leaves[3] = withAmountSeq(&tgt, 1_400, 0)
	ledger, _ := testLedger(t)
	err := ledger.approve(rules{treeID: id, reclaimKey: &reclaim},
		prevOutPoint(0), cur, next)
	if err != nil {
		t.Fatal(err)
	}
	if ledger.records[floorKey(id, &src)].Ambiguous {
		t.Fatal("a transfer made its source's body ambiguous")
	}
}
