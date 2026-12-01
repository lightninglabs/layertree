package txn

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// consensusError runs btcd's context-free and input checks over a spend. It
// shares no code with the builders. A spend can carry valid signatures over a
// transaction no block may contain, so Verify alone does not show it is valid.
func consensusError(s *Spend) error {
	tx := btcutil.NewTx(s.Tx)
	if err := blockchain.CheckTransactionSanity(tx); err != nil {
		return err
	}
	view := blockchain.NewUtxoViewpoint()
	for op, out := range s.PrevOuts {
		// Enter the output under the outpoint the spend names.
		entry := blockchain.NewUtxoEntry(out, 1, false)
		view.Entries()[op] = entry
	}
	_, err := blockchain.CheckTransactionInputs(
		tx, 1_000_000, view, &chaincfg.MainNetParams,
	)
	return err
}

// TestBuiltSpendsAreConsensusValid gives the exit builder random values near
// every limit and checks that whatever it builds and signs, btcd accepts. The
// counts at the end show it built some requests and refused others.
func TestBuiltSpendsAreConsensusValid(t *testing.T) {
	edges := []int64{
		-1, 0, 1, 330, 5_000, MaxMoney / 2, MaxMoney/2 + 1,
		MaxMoney - 1, MaxMoney, MaxMoney + 1, 1<<63 - 1,
	}
	for _, tier := range []Tier{Full, Mid, Min, CCV, CCV0} {
		t.Run(tier.String(), func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(tier) + 1))
			w := newWorld(t, caseSpec{tier: tier, depth: 4})
			_, _, _, _, sBob, _ := w.base()
			treeSum := int64(w.st.Tree.Root().Sum)
			pick := func() int64 {
				v := edges[rng.Intn(len(edges))]
				if rng.Intn(3) == 0 {
					v = MaxMoney - treeSum + int64(rng.Intn(5)) - 2
				}
				return v
			}

			built, refused := 0, 0
			for i := 0; i < 400; i++ {
				opts := &TxOpts{}
				nIn := 1
				if tier != Min {
					nIn += rng.Intn(2)
				}
				var total int64
				valid := true
				for k := 0; k < nIn; k++ {
					v := pick()
					index := 1 + k
					if rng.Intn(6) == 0 {
						index = rng.Intn(2)
					}
					opts.Inputs = append(opts.Inputs, ExtraInput{
						OutPoint: prevOutPoint(index),
						Sequence: TreeSequence,
						PrevOut:  wire.NewTxOut(v, p2wpkh(t)),
					})
					valid = valid && v >= 0 && v <= MaxMoney
					if valid {
						total += v
					}
				}
				for k := rng.Intn(3); k > 0; k-- {
					opts.Outputs = append(opts.Outputs,
						wire.NewTxOut(pick(), p2wpkh(t)))
				}

				spend, _, err := BuildExit(
					w.st, []ExitStep{{Pos: sBob}}, opts,
				)
				if err != nil {
					refused++
					continue
				}
				built++
				if err := spend.Sign(w.keys...); err != nil {
					t.Fatalf("sign: %v", err)
				}
				if err := spend.Verify(); err != nil {
					t.Fatalf("verify: %v", err)
				}
				if err := consensusError(spend); err != nil {
					t.Fatalf("built and signed an invalid "+
						"transaction: %v (inputs %d + %d)",
						err, treeSum, total)
				}
			}
			if built < 10 || refused < 10 {
				t.Fatalf("too little coverage: %d built, %d refused",
					built, refused)
			}
		})
	}
}

// TestMoneyTotals is the exact boundary of the two totals consensus limits.
func TestMoneyTotals(t *testing.T) {
	w := newWorld(t, caseSpec{tier: Full, depth: 4})
	_, _, _, _, sBob, _ := w.base()
	treeSum := int64(w.st.Tree.Root().Sum)

	for _, over := range []int64{0, 1} {
		in := MaxMoney - treeSum + over
		spend, next, err := BuildExit(w.st, []ExitStep{{Pos: sBob}},
			&TxOpts{
				Inputs:  w.fee(in),
				Outputs: []*wire.TxOut{wire.NewTxOut(in, p2wpkh(t))},
			})
		if (err == nil) != (over == 0) {
			t.Fatalf("totals %d above MaxMoney: %v", over, err)
		}
		if err == nil {
			checkSpend(t, w, w.st.Tree, spend, next)
			if err := consensusError(spend); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestMinElementBoundary walks an extra output's script one byte at a time
// across the 520-byte element limit and checks that the builder stops exactly
// there. The joined outputs are what OP_CAT leaves on the stack.
func TestMinElementBoundary(t *testing.T) {
	w := newWorld(t, caseSpec{tier: Min, depth: 4})
	_, _, _, _, sBob, _ := w.base()

	seen := map[bool]int{}
	for n := 400; n <= 440; n++ {
		out := wire.NewTxOut(330, bytes.Repeat([]byte{0x51}, n))
		size := 2*43 + out.SerializeSize()
		_, _, err := BuildExit(w.st, []ExitStep{{Pos: sBob}}, &TxOpts{
			Inputs: w.fee(10_000), Outputs: []*wire.TxOut{out},
		})
		fits := size <= txscript.MaxScriptElementSize
		if (err == nil) != fits {
			t.Fatalf("%d joined bytes: %v", size, err)
		}
		seen[fits]++
	}
	if seen[true] == 0 || seen[false] == 0 {
		t.Fatalf("did not cross the limit: %v", seen)
	}
}

// TestSequencesPreserved checks that no builder rewrites a fee input's
// relative lock. MIN may change the sequence to grind, so it must refuse every
// active lock, and it must never turn one on.
func TestSequencesPreserved(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for _, tier := range []Tier{Full, Mid, Min, CCV, CCV0} {
		w := newWorld(t, caseSpec{tier: tier, depth: 4})
		_, _, _, _, sBob, _ := w.base()
		for i := 0; i < 40; i++ {
			seq := rng.Uint32()
			switch i {
			case 0:
				seq = 0
			case 1:
				seq = wire.SequenceLockTimeDisabled - 1
			case 2:
				seq = wire.SequenceLockTimeDisabled
			case 3:
				seq = wire.MaxTxInSequenceNum
			}
			locked := seq&wire.SequenceLockTimeDisabled == 0
			in := w.fee(5_000)
			in[0].Sequence = seq
			spend, _, err := BuildExit(w.st, []ExitStep{{Pos: sBob}},
				&TxOpts{Inputs: in})
			if tier == Min && locked {
				if err == nil {
					t.Fatalf("MIN overwrote the lock %#x", seq)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s seq %#x: %v", tier, seq, err)
			}
			got := spend.Tx.TxIn[1].Sequence
			if tier != Min && got != seq {
				t.Fatalf("%s changed %#x to %#x", tier, seq, got)
			}
			if got&wire.SequenceLockTimeDisabled == 0 && !locked {
				t.Fatalf("%s turned on a lock: %#x", tier, got)
			}
		}
	}
}
