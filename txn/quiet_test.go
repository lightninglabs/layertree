package txn

import (
	"crypto/sha256"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire"

	"github.com/roasbeef/layertree/tree"
)

// testChain is a view of the chain that the test moves by hand. onSettled
// runs after Settled has read its answer, as a block arriving then would.
type testChain struct {
	current, settled map[wire.OutPoint]bool
	currentErr       error
	settledErr       error
	onSettled        func()
}

func newTestChain(current ...wire.OutPoint) *testChain {
	c := &testChain{
		current: make(map[wire.OutPoint]bool),
		settled: make(map[wire.OutPoint]bool),
	}
	for _, op := range current {
		c.current[op] = true
	}
	return c
}

func (c *testChain) Current(op wire.OutPoint) (bool, error) {
	return c.current[op], c.currentErr
}

func (c *testChain) Settled(op wire.OutPoint) (bool, error) {
	settled := c.settled[op]
	if c.onSettled != nil {
		c.onSettled()
	}
	return settled, c.settledErr
}

// spend makes a spend of from final, with to as the output it leaves.
func (c *testChain) spend(from, to wire.OutPoint) {
	delete(c.current, from)
	c.settled[from], c.current[to] = true, true
}

// memWrites stands for a party's database. It outlives its quiet periods.
type memWrites struct {
	writes map[FloorKey][]wire.OutPoint
	fail   error
}

func (m *memWrites) Load() (map[FloorKey][]wire.OutPoint, error) {
	return maps.Clone(m.writes), m.fail
}

func (m *memWrites) Put(key FloorKey, outs []wire.OutPoint) error {
	if m.fail != nil {
		return m.fail
	}
	m.writes[key] = outs
	return nil
}

func newQuiet(t *testing.T, c Finality) (*QuietPeriod, *memWrites) {
	t.Helper()
	store := &memWrites{writes: make(map[FloorKey][]wire.OutPoint)}
	q, err := NewQuietPeriod(c, store)
	if err != nil {
		t.Fatal(err)
	}
	return q, store
}

// testQuiet is a quiet period for tests that make no new payment.
func testQuiet(t *testing.T) *QuietPeriod {
	q, _ := newQuiet(t, newTestChain())
	return q
}

// payer makes a new payment from a source, as one of the two parties.
type payer func(q *QuietPeriod, src Source) error

// payers are the operator, signing a voucher, and the recipient, releasing a
// preimage. Each checks that nothing was signed or released if it fails.
func payers(t *testing.T) map[string]payer {
	signer, preimage := sk("operator-owner"), [32]byte{7}
	hash := sha256.Sum256(preimage[:])
	return map[string]payer{
		"operator": func(q *QuietPeriod, src Source) error {
			ledger, err := NewFloorLedger(&memFloors{
				records: make(map[FloorKey]FloorRecord),
			}, q)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := ledger.SignPaymentVoucher(signer, src, 500, &hash)
			if (err == nil) != (sig != nil) {
				t.Fatalf("signature %x, error %v", sig, err)
			}
			if err != nil && len(ledger.records) != 0 {
				t.Fatal("a refused voucher was recorded")
			}
			return err
		},
		"recipient": func(q *QuietPeriod, src Source) error {
			msg := tree.VoucherMMsg(src.TreeID, src.Leaf, 500, &hash)
			sig, err := SignSchnorr(signer, msg[:])
			if err != nil {
				t.Fatal(err)
			}
			released := false
			err = q.ReleasePreimage(src, 500, sig, preimage,
				func() error { released = true; return nil })
			if (err == nil) != released {
				t.Fatalf("released %v, error %v", released, err)
			}
			return err
		},
	}
}

func testSource(op wire.OutPoint) Source {
	return Source{
		TreeID: suiteTreeID(), OutPoint: op,
		Leaf: &tree.Leaf{
			Amount: 1_000, OwnerKey: xonly(sk("operator-owner")), Nonce: 1,
		},
	}
}

func noSign() error { return nil }

// TestQuietPeriod follows a write from its signature until its outcome is
// final, for each party. Only the final outcome ends the quiet period.
func TestQuietPeriod(t *testing.T) {
	first, second := prevOutPoint(0), prevOutPoint(1)
	for name, pay := range payers(t) {
		t.Run(name, func(t *testing.T) {
			want := func(got, want error, when string) {
				t.Helper()
				if !errors.Is(got, want) || want == nil && got != nil {
					t.Fatalf("%s: %v, want %v", when, got, want)
				}
			}
			src := testSource(first)

			// A new source: its write is not final, then it is.
			chain := newTestChain()
			q, store := newQuiet(t, chain)
			want(pay(q, src), ErrNotFinal, "before its write is final")
			chain.current[first] = true
			want(pay(q, src), nil, "once its write is final")

			// A write to a new nonce quiets both leaves, through a
			// restart and whether or not it has been seen. Another
			// leaf, and the same leaf of another lineage, are free.
			next := *src.Leaf
			next.Nonce++
			leaves := []*tree.Leaf{src.Leaf, nil, &next}
			want(q.SignWrite(src.TreeID, first, leaves, noSign), nil, "write")
			q, err := NewQuietPeriod(chain, store)
			want(err, nil, "restart")
			after := src
			after.Leaf = &next
			want(pay(q, src), ErrQuiet, "the old leaf")
			want(pay(q, after), ErrQuiet, "the new leaf")
			other, lineage := testSource(first), src
			other.Leaf.Nonce = 9
			lineage.TreeID[0]++
			want(pay(q, other), nil, "another leaf")
			want(pay(q, lineage), nil, "another lineage")

			// An unconfirmed spend by someone else starts another
			// version. Both outputs must settle.
			want(q.SignWrite(src.TreeID, second, leaves, noSign), nil,
				"second write")
			want(q.SignWrite(src.TreeID, second, leaves, noSign), nil,
				"second write again")
			if n := len(store.writes[leafKey(src.TreeID, &next)]); n != 2 {
				t.Fatalf("%d outputs recorded", n)
			}
			chain.spend(first, second)
			want(pay(q, after), ErrQuiet, "the first write is final")
			third := prevOutPoint(2)
			chain.spend(second, third)

			// The outcome is final, but the state before it is not the
			// latest final state any more.
			want(pay(q, after), ErrNotFinal, "an old final state")
			after.OutPoint = third
			want(pay(q, after), nil, "the latest final state")

			// Settled outputs are dropped when the next is recorded.
			want(q.SignWrite(src.TreeID, third, leaves, noSign), nil,
				"third write")
			if n := len(store.writes[leafKey(src.TreeID, &next)]); n != 1 {
				t.Fatalf("%d outputs left", n)
			}
		})
	}
}

// TestQuietPeriodBlockBetweenChecks has a write become final between the two
// questions a payment asks the chain. Asked in the other order, the answers
// would allow a payment from the leaf as it was before the write.
func TestQuietPeriodBlockBetweenChecks(t *testing.T) {
	first, second := prevOutPoint(0), prevOutPoint(1)
	for name, pay := range payers(t) {
		t.Run(name, func(t *testing.T) {
			// The write settles just after Settled has answered.
			chain := newTestChain(first)
			q, _ := newQuiet(t, chain)
			src := testSource(first)
			err := q.SignWrite(src.TreeID, first,
				[]*tree.Leaf{src.Leaf}, noSign)
			if err != nil {
				t.Fatal(err)
			}
			chain.onSettled = func() { chain.spend(first, second) }
			if err := pay(q, src); !errors.Is(err, ErrQuiet) {
				t.Fatalf("settled after the question: %v", err)
			}
			if err := pay(q, src); !errors.Is(err, ErrNotFinal) {
				t.Fatalf("settled before the question: %v", err)
			}

			// Current answers as of before the block if it is asked
			// first, so it must be asked second.
			order := &orderChain{}
			q, _ = newQuiet(t, order)
			err = q.SignWrite(src.TreeID, first,
				[]*tree.Leaf{src.Leaf}, noSign)
			if err != nil {
				t.Fatal(err)
			}
			if err := pay(q, src); !errors.Is(err, ErrNotFinal) {
				t.Fatalf("block between the questions: %v", err)
			}
		})
	}
}

// orderChain is a chain on which the write becomes final right after the
// first question it is asked. If that is Current, it answers from before the
// block and Settled from after it, and both say yes.
type orderChain struct{ final bool }

func (c *orderChain) Current(wire.OutPoint) (bool, error) {
	before := !c.final
	c.final = true
	return before, nil
}

func (c *orderChain) Settled(wire.OutPoint) (bool, error) {
	c.final = true
	return true, nil
}

// TestQuietPeriodRefusesOnError checks that nothing is signed, paid or
// released when the store or the chain cannot answer.
func TestQuietPeriodRefusesOnError(t *testing.T) {
	op, down := prevOutPoint(0), errors.New("down")
	src := testSource(op)
	leaves := []*tree.Leaf{src.Leaf}

	for name, pay := range payers(t) {
		t.Run(name, func(t *testing.T) {
			chain := newTestChain(op)
			q, _ := newQuiet(t, chain)
			chain.currentErr = down
			if err := pay(q, src); !errors.Is(err, down) {
				t.Fatalf("no answer from Current: %v", err)
			}
			chain.currentErr = nil
			err := q.SignWrite(src.TreeID, op, leaves, noSign)
			if err != nil {
				t.Fatal(err)
			}
			chain.settled[op], chain.settledErr = true, down
			if err := pay(q, src); !errors.Is(err, down) {
				t.Fatalf("no answer from Settled: %v", err)
			}
			chain.settledErr = nil
		})
	}

	chain := newTestChain(op)
	q, store := newQuiet(t, chain)
	signed := false
	sign := func() error { signed = true; return nil }
	store.fail = down
	err := q.SignWrite(src.TreeID, op, leaves, sign)
	if !errors.Is(err, down) || signed {
		t.Fatalf("no record: signed %v, %v", signed, err)
	}
	if _, err := NewQuietPeriod(chain, store); !errors.Is(err, down) {
		t.Fatalf("unreadable store: %v", err)
	}
	store.fail = nil

	// A failed signature may still have been sent, so its record stays.
	err = q.SignWrite(src.TreeID, op, leaves, func() error { return down })
	if !errors.Is(err, down) {
		t.Fatalf("failed signature: %v", err)
	}
	if err := q.pay(src, noSign); !errors.Is(err, ErrQuiet) {
		t.Fatalf("after a failed signature: %v", err)
	}

	none := Source{OutPoint: op}
	if err := q.ReleasePreimage(none, 0, nil, [32]byte{}, noSign); err == nil {
		t.Fatal("released with no source leaf")
	}
	if _, err := NewQuietPeriod(nil, store); err == nil {
		t.Fatal("a quiet period with no chain")
	}
	if _, err := NewQuietPeriod(chain, nil); err == nil {
		t.Fatal("a quiet period with no store")
	}
	floors := &memFloors{records: make(map[FloorKey]FloorRecord)}
	if _, err := NewFloorLedger(floors, nil); err == nil {
		t.Fatal("a ledger with no quiet period")
	}
}

// TestReleasePreimageVoucher checks that a preimage is released only for a
// voucher over this source that the preimage redeems.
func TestReleasePreimageVoucher(t *testing.T) {
	src, preimage := testSource(prevOutPoint(0)), [32]byte{7}
	hash := sha256.Sum256(preimage[:])
	q, _ := newQuiet(t, newTestChain(src.OutPoint))
	sign := func(leaf *tree.Leaf, floor uint64, ph *[32]byte) []byte {
		msg := tree.VoucherMMsg(src.TreeID, leaf, floor, ph)
		sig, err := SignSchnorr(sk("operator-owner"), msg[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	moved := withAmountSeq(src.Leaf, src.Leaf.Amount, src.Leaf.Seq+1)
	wrong := [32]byte{8}
	for name, c := range map[string]struct {
		floor uint64
		sig   []byte
	}{
		"another body":       {500, sign(moved, 500, &hash)},
		"another level":      {500, sign(src.Leaf, 600, &hash)},
		"another hash":       {500, sign(src.Leaf, 500, &wrong)},
		"no hash":            {500, sign(src.Leaf, 500, nil)},
		"nothing to pay":     {1_000, sign(src.Leaf, 1_000, &hash)},
		"not even a voucher": {500, nil},
	} {
		err := q.ReleasePreimage(src, c.floor, c.sig, preimage,
			func() error {
				t.Fatalf("%s: released", name)
				return nil
			})
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
}

// TestQuietPeriodLock starts a write during a payment and a payment during a
// write. Each must wait, and the payment must then see the write.
func TestQuietPeriodLock(t *testing.T) {
	op := prevOutPoint(0)
	src := testSource(op)
	leaves := []*tree.Leaf{src.Leaf}
	blocked := func(done chan error, what string) {
		t.Helper()
		select {
		case <-done:
			t.Fatalf("%s did not wait", what)
		case <-time.After(20 * time.Millisecond):
		}
	}

	q, store := newQuiet(t, newTestChain(op))
	wrote := make(chan error, 1)
	err := q.pay(src, func() error {
		go func() {
			wrote <- q.SignWrite(src.TreeID, op, leaves, noSign)
		}()
		blocked(wrote, "a write during a payment")
		if len(store.writes) != 0 {
			t.Fatal("a write was recorded during a payment")
		}
		return nil
	})
	if err != nil || <-wrote != nil {
		t.Fatalf("payment, then write: %v", err)
	}

	q, _ = newQuiet(t, newTestChain(op))
	paid := make(chan error, 1)
	err = q.SignWrite(src.TreeID, op, leaves, func() error {
		go func() { paid <- q.pay(src, noSign) }()
		blocked(paid, "a payment during a write")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-paid; !errors.Is(err, ErrQuiet) {
		t.Fatalf("write, then payment: %v", err)
	}
}

// TestBuildersStartQuietPeriod checks which of the operator's transactions
// start a quiet period for P, and that replacement vouchers are exempt.
func TestBuildersStartQuietPeriod(t *testing.T) {
	signer := sk("operator-owner")
	for tier, opts := range mergeOptions(sk("operator")) {
		t.Run(tier.String(), func(t *testing.T) {
			type route func(a *replay, opts *TxOpts) error
			update := func(amount uint64, seq uint32) route {
				return func(a *replay, opts *TxOpts) error {
					_, _, err := BuildUpdate(a.st, 2,
						withAmountSeq(a.p, amount, seq), opts)
					return err
				}
			}
			join := func(height int) route {
				return func(a *replay, opts *TxOpts) error {
					if height < 0 {
						_, _, err := BuildJoinK(a.st,
							[]PlacedLeaf{{Pos: 2, Leaf: a.p}}, opts)
						return err
					}
					_, _, err := BuildJoin(a.st, height, 2,
						map[uint64]*tree.Leaf{0: a.p}, opts)
					return err
				}
			}
			for name, c := range map[string]struct {
				route route
				isNew bool
				quiet bool
			}{
				"decrease": {update(190_000, 0), false, true},
				"new body": {update(400_000, 1), false, true},
				"JOIN":     {join(0), true, true},
				"another leaf": {func(a *replay, opts *TxOpts) error {
					_, _, err := BuildUpdate(a.st, 3,
						withAmountSeq(a.l, 60_000, 1), opts)
					return err
				}, false, false},
				"REWRITE": {func(a *replay, opts *TxOpts) error {
					_, _, err := BuildRewrite(a.st, 1, 1,
						map[uint64]*tree.Leaf{
							0: withAmountSeq(a.p, 190_000, 0), 1: a.l,
						}, true, opts)
					return err
				}, false, true},
			} {
				a := newReplay(t, opts)
				chain := newTestChain(a.st.OutPoint)
				q, _ := newQuiet(t, chain)
				ledger, err := NewFloorLedger(&memFloors{
					records: make(map[FloorKey]FloorRecord),
				}, q)
				a.must(err)
				a.st.Ledger = ledger
				if c.isNew {
					delete(a.st.Tree.Leaves, 2)
				}
				a.must(c.route(a, &TxOpts{Inputs: a.fee(500_000)}))

				src := Source{a.treeID(), a.p, a.st.OutPoint}
				_, err = ledger.SignPaymentVoucher(signer, src,
					replayFloor, nil)
				if c.quiet != errors.Is(err, ErrQuiet) ||
					!c.quiet && err != nil {

					t.Fatalf("%s: payment = %v", name, err)
				}
				_, err = ledger.SignReplacementVoucher(signer,
					a.treeID(), a.p, replayFloor, nil)
				// Both writes that lower P keep its body, so a
				// replacement could be redeemed at the old amount.
				var want error
				if name == "decrease" || name == "REWRITE" {
					want = ErrAmbiguous
				}
				if !errors.Is(err, want) {
					t.Fatalf("%s: replacement = %v", name, err)
				}
				chain.spend(src.OutPoint, prevOutPoint(1))
				src.OutPoint = prevOutPoint(1)
				_, err = ledger.SignPaymentVoucher(signer, src,
					replayFloor, nil)
				if err != nil {
					t.Fatalf("%s: once final = %v", name, err)
				}
			}

			// A write the ledger refuses starts no quiet period.
			a := newReplay(t, opts)
			q, store := newQuiet(t, newTestChain(a.st.OutPoint))
			var err error
			a.st.Ledger, err = NewFloorLedger(&memFloors{
				records: make(map[FloorKey]FloorRecord),
			}, q)
			a.must(err)
			_, err = a.st.Ledger.SignPaymentVoucher(signer,
				Source{a.treeID(), a.p, a.st.OutPoint}, replayFloor, nil)
			a.must(err)
			err = update(230_000, 0)(a, &TxOpts{Inputs: a.fee(500_000)})
			if !errors.Is(err, ErrFloorSigned) || len(store.writes) != 0 {
				t.Fatalf("refused write: %v, %d records", err,
					len(store.writes))
			}

			// A write that cannot be recorded is not built.
			store.fail = errors.New("disk full")
			err = update(190_000, 0)(a, &TxOpts{Inputs: a.fee(500_000)})
			if !errors.Is(err, store.fail) {
				t.Fatalf("write with no record: %v", err)
			}
		})
	}
}

// TestTransferStartsNoQuietPeriod checks that a 7.9 rule 8 transfer, which
// pays the recipient, starts no quiet period, and that other changes of the
// same pair do.
func TestTransferStartsNoQuietPeriod(t *testing.T) {
	reclaim := xonly(sk("reclaim"))
	r := rules{reclaimKey: &reclaim}
	leaf := func(amount uint64, nonce uint32, evictor [32]byte) *tree.Leaf {
		return &tree.Leaf{Amount: amount, Nonce: nonce, EvictorKey: evictor}
	}
	p, l := leaf(100, 1, reclaim), leaf(50, 2, [32]byte{})
	at := func(pos uint64, a, b *tree.Leaf) *tree.Tree {
		tr := tree.New(3)
		tr.Leaves[pos], tr.Leaves[pos+1] = a, b
		return tr
	}
	fixed := leaf(100, 1, [32]byte{})
	for name, c := range map[string]struct {
		pos           uint64
		p, newP, newL *tree.Leaf
		want          int
	}{
		"transfer":         {2, p, withAmountSeq(p, 70, 0), withAmountSeq(l, 80, 0), 0},
		"unbalanced":       {2, p, withAmountSeq(p, 70, 0), withAmountSeq(l, 79, 0), 4},
		"backwards":        {2, p, withAmountSeq(p, 110, 0), withAmountSeq(l, 40, 0), 4},
		"new source body":  {2, p, withAmountSeq(p, 70, 1), withAmountSeq(l, 80, 0), 4},
		"new target body":  {2, p, withAmountSeq(p, 70, 0), withAmountSeq(l, 80, 1), 4},
		"not reclaimable":  {2, fixed, withAmountSeq(fixed, 70, 0), withAmountSeq(l, 80, 0), 4},
		"not a pair":       {3, p, withAmountSeq(p, 70, 0), withAmountSeq(l, 80, 0), 4},
		"nothing":          {2, p, p, l, 0},
		"source, up alone": {2, p, withAmountSeq(p, 110, 0), l, 2},
	} {
		got := 0
		for _, changed := range r.changedLeaves(
			at(c.pos, c.p, l), at(c.pos, c.newP, c.newL),
		) {
			if changed != nil {
				got++
			}
		}
		if got != c.want {
			t.Errorf("%s: %d leaves changed, want %d", name, got, c.want)
		}
	}

	// The same through the builder, in each tier that has the transfer.
	signer := sk("operator-owner")
	for _, tier := range []Tier{Full, Mid, CCV, CCV0} {
		op := sk("operator")
		opts := pendingOptions(caseSpec{tier: tier}, xonly(op), suiteTreeID())
		st, err := NewTreeState(tree.New(4), opts, prevOutPoint(0))
		if err != nil {
			t.Fatal(err)
		}
		rs, err := st.rules()
		if err != nil {
			t.Fatal(err)
		}
		w := &world{t: t, depth: 4, op: op, st: st, r: rs}
		q, store := newQuiet(t, newTestChain(st.OutPoint))
		st.Ledger, err = NewFloorLedger(&memFloors{
			records: make(map[FloorKey]FloorRecord),
		}, q)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := settle(w, false); err != nil {
			t.Fatalf("%v: %v", tier, err)
		}
		if len(store.writes) != 0 {
			t.Fatalf("%v: a transfer started a quiet period", tier)
		}
		source := floorKey(w.treeID(), st.Tree.Leaves[2])
		if st.Ledger.records[source].Ambiguous {
			t.Fatalf("%v: a transfer made its source ambiguous", tier)
		}
		pos := Source{w.treeID(), st.Tree.Leaves[2], st.OutPoint}
		_, err = st.Ledger.SignPaymentVoucher(signer, pos, 13_000, nil)
		if err != nil {
			t.Fatalf("%v: payment during a transfer: %v", tier, err)
		}

		// The roll replaces P after its deadline, so it does start one.
		_, _, err = BuildRewrite(st, 1, 1, map[uint64]*tree.Leaf{
			0: w.pendingLeaf(20_000, pendingDeadline+144, "next"),
			1: st.Tree.Leaves[3],
		}, false, &TxOpts{
			Inputs: w.fee(50_000), LockTime: pendingDeadline,
		})
		if err != nil {
			t.Fatalf("%v: roll: %v", tier, err)
		}
		_, err = st.Ledger.SignPaymentVoucher(signer, pos, 12_000, nil)
		if !errors.Is(err, ErrQuiet) {
			t.Fatalf("%v: payment during a roll: %v", tier, err)
		}
	}
}
