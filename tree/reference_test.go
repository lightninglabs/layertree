package tree

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// refNode is the node at (height, index), computed with big integers: a
// subtree covers [index * 2^height, (index + 1) * 2^height). No shift here can
// wrap, which is what the uint64 arithmetic in Subtree got wrong at 2^64.
func refNode(leaves map[uint64]*Leaf, height int, index *big.Int) Node {
	size := new(big.Int).Lsh(big.NewInt(1), uint(height))
	lo := new(big.Int).Mul(index, size)
	hi := new(big.Int).Add(lo, size)

	var inside []uint64
	for pos := range leaves {
		p := new(big.Int).SetUint64(pos)
		if p.Cmp(lo) >= 0 && p.Cmp(hi) < 0 {
			inside = append(inside, pos)
		}
	}
	switch {
	case len(inside) == 0:
		return EmptyNode(height)
	case height == 0:
		return leaves[inside[0]].Node()
	}
	left := new(big.Int).Lsh(index, 1)
	right := new(big.Int).Add(left, big.NewInt(1))
	return Parent(
		refNode(leaves, height-1, left), refNode(leaves, height-1, right),
	)
}

// TestTreeMatchesBigIntReference compares roots, subtrees and paths with the
// reference at the depths where uint64 arithmetic can go wrong, with leaves
// placed on both sides of every power of two a shift can cross.
func TestTreeMatchesBigIntReference(t *testing.T) {
	rng := rand.New(rand.NewSource(21))
	for _, depth := range []int{1, 2, 31, 32, 33, 62, 63, 64} {
		last := ^uint64(0) >> uint(64-depth)
		edges := []uint64{0, last, last / 2, last/2 + 1}
		for bit := 1; bit < depth; bit++ {
			p := uint64(1) << uint(bit)
			edges = append(edges, p-1, p, last-p+1, last-p)
		}
		for round := 0; round < 12; round++ {
			tr := New(depth)
			for n := 1 + rng.Intn(5); n > 0; n-- {
				pos := edges[rng.Intn(len(edges))]
				if rng.Intn(3) == 0 {
					pos = rng.Uint64() & last
				}
				tr.Leaves[pos] = &Leaf{
					Amount: uint64(1 + rng.Intn(1_000_000)),
					Nonce:  rng.Uint32(),
				}
			}
			root := refNode(tr.Leaves, depth, new(big.Int))
			if got := tr.Root(); got != root {
				t.Fatalf("depth %d: root %+v, want %+v",
					depth, got, root)
			}
			check := append([]uint64{0, last}, edges[rng.Intn(len(edges))])
			for pos := range tr.Leaves {
				check = append(check, pos)
			}
			for _, pos := range check {
				for _, height := range []int{0, 1, depth - 1} {
					idx := new(big.Int).SetUint64(pos)
					idx.Rsh(idx, uint(height))
					for h, step := range tr.Path(pos, height) {
						level := new(big.Int).Rsh(idx, uint(h))
						dir := level.Bit(0) == 1
						sib := new(big.Int).Xor(level, big.NewInt(1))
						want := refNode(tr.Leaves, height+h, sib)
						if step.Dir != dir || step.Sibling != want {
							t.Fatalf("depth %d pos %#x height "+
								"%d step %d differs", depth,
								pos, height, h)
						}
					}
					node := refNode(tr.Leaves, height, idx)
					if got := tr.Subtree(height, idx.Uint64()); got != node {
						t.Fatalf("depth %d subtree (%d, %v) differs",
							depth, height, idx)
					}
					folded, err := Fold(node, tr.Path(pos, height))
					if err != nil || folded != root {
						t.Fatalf("depth %d pos %#x: fold %+v, %v",
							depth, pos, folded, err)
					}
				}
			}
		}
	}
}

// TestPosLoMatchesScriptNumbers compares PosLoMinimal with btcd's script
// engine, which applies the CScriptNum rule the 0xC0 scripts run under. The
// script takes pos_lo as a number, so an accepted leaf's four bytes have to be
// a minimal positive one.
func TestPosLoMatchesScriptNumbers(t *testing.T) {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	minimalPositive := func(b []byte) bool {
		script, err := txscript.NewScriptBuilder().AddData(b).
			AddOp(txscript.OP_0).AddOp(txscript.OP_GREATERTHAN).Script()
		if err != nil {
			t.Fatal(err)
		}
		vm, err := txscript.NewEngine(script, tx, 0,
			txscript.ScriptVerifyMinimalData, nil, nil, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		return vm.Execute() == nil
	}

	var accepted, signExtended, nonMinimal, negative int
	for nonce := uint32(0); nonce < 60_000; nonce++ {
		leaf := &Leaf{Nonce: nonce}
		h := leaf.PosHash()
		n := uint64(h[0]) | uint64(h[1])<<8 | uint64(h[2])<<16 |
			uint64(h[3])<<24

		// Look at every value near a rule's edge and a sample of the rest.
		if h[3] != 0 && h[3] != 0x7f && h[3] != 0x80 && nonce%37 != 0 {
			continue
		}
		usable := minimalPositive(h[:4])
		switch {
		case usable && h[3] == 0:
			signExtended++
		case !usable && h[3]&0x80 != 0:
			negative++
		case !usable:
			nonMinimal++
		}
		for depth := 20; depth <= 34; depth++ {
			want := usable && depth <= 31 && n < uint64(1)<<uint(depth)
			if got := leaf.PosLoMinimal(depth); got != want {
				t.Fatalf("nonce %d (%x) at depth %d: %v, want %v",
					nonce, h[:4], depth, got, want)
			}
			if want {
				accepted++
			}
		}
	}
	if accepted == 0 || signExtended == 0 || nonMinimal == 0 || negative == 0 {
		t.Fatalf("missing a case: %d %d %d %d", accepted, signExtended,
			nonMinimal, negative)
	}
}
