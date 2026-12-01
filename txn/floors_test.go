package txn

import (
	"errors"
	"maps"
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
	ledger, err := NewFloorLedger(store)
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
	vsig, err := signer.SignMergeVoucher(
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
				_, err := a.st.Ledger.SignMergeVoucher(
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
			a.st.Ledger, err = NewFloorLedger(store)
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
			a.st.Ledger, err = NewFloorLedger(store)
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

	if _, err := NewFloorLedger(nil); err == nil {
		t.Fatal("a ledger with no store")
	}
	ledger, store := testLedger(t)
	store.fail = errors.New("disk full")
	sig, err := ledger.SignMergeVoucher(key, id, p, 500, nil)
	if !errors.Is(err, store.fail) || sig != nil {
		t.Fatalf("signed without a record: %v", err)
	}
	err = ledger.approve(id, at(p), at(up(p)))
	if !errors.Is(err, store.fail) {
		t.Fatalf("approved without a record: %v", err)
	}
	store.fail = nil

	for _, floor := range []uint64{1_000, 1_001} {
		_, err := ledger.SignMergeVoucher(key, id, p, floor, nil)
		if err == nil {
			t.Fatalf("signed a level of %d on 1000", floor)
		}
	}
	for _, floor := range []uint64{600, 0, 800} {
		_, err := ledger.SignMergeVoucher(key, id, p, floor, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	got := store.records[floorKey(id, p)]
	if got != (FloorRecord{Floor: true}) {
		t.Fatalf("record %+v", got)
	}

	// q's raise is in the same refused write as p's, so it leaves nothing.
	err = ledger.approve(id, at(p, q), at(up(p), up(q)))
	if !errors.Is(err, ErrFloorSigned) {
		t.Fatalf("mixed write = %v", err)
	}
	if _, err := ledger.SignMergeVoucher(key, id, q, 1, nil); err != nil {
		t.Fatalf("a refused raise was recorded: %v", err)
	}

	// Another lineage's body is another body.
	other := id
	other[0]++
	if err := ledger.approve(other, at(p), at(up(p))); err != nil {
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
			claim.EvictorKey = a.l.EvictorKey
			claim.EvictAfter = a.l.EvictAfter
			a.must(carve(a, &claim))

			_, err := a.st.Ledger.SignMergeVoucher(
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
