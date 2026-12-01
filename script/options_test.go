package script

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// TestConsentOptionSets compiles every consent-related option set of every
// tier and compares its REWRITE members with the ones spec 7.9 rule 7 allows.
// The covenant is the union of the taptree's leaves, so this is a property of
// the set and no per-script test can see it. The expected set is derived here
// from the flags, not from RewriteConsent. tools/test_options.py is the
// Python half.
func TestConsentOptionSets(t *testing.T) {
	const depth = 3
	var (
		op, tid, rk [32]byte
		heights     = []int{0, 1, 2, 3, 4}
	)
	op[0], tid[0], rk[0] = 0x11, 0xaa, 0x22

	type flags struct {
		updateX, claim, claimH, claimX, claimHX, rewriteX bool
		reclaim                                           *[32]byte
	}
	full := func(f flags) []FullNamedScript {
		return FullTreeOptions{
			OperatorKey: op, TreeID: tid, UpdateX: f.updateX,
			Claim: f.claim, ClaimH: f.claimH, ClaimX: f.claimX,
			ClaimHX: f.claimHX, RewriteX: f.rewriteX,
			RewriteHeights: heights, ReclaimKey: f.reclaim,
		}.Scripts(depth)
	}
	mid := func(f flags) []FullNamedScript {
		return MidTreeOptions{
			OperatorKey: op, TreeID: tid, UpdateX: f.updateX,
			Claim: f.claim, ClaimH: f.claimH, ClaimX: f.claimX,
			ClaimHX: f.claimHX, RewriteX: f.rewriteX,
			RewriteHeights: heights, ReclaimKey: f.reclaim,
		}.Scripts(depth)
	}
	ccv := func(c0 bool) func(flags) []FullNamedScript {
		return func(f flags) []FullNamedScript {
			return CCVTreeOptions{
				OperatorKey: op, TreeID: tid, C0: c0,
				UpdateX: f.updateX, Claim: f.claim, ClaimH: f.claimH,
				ClaimX: f.claimX, ClaimHX: f.claimHX,
				RewriteX: f.rewriteX, RewriteHeights: heights,
				ReclaimKey: f.reclaim,
			}.Scripts(depth)
		}
	}

	for name, compile := range map[string]func(flags) []FullNamedScript{
		"FULL": full, "MID": mid, "CCV": ccv(false), "CCV0": ccv(true),
	} {
		for bits := 0; bits < 1<<7; bits++ {
			on := func(i int) bool { return bits&(1<<i) != 0 }
			f := flags{
				updateX: on(0), claim: on(1), claimH: on(2),
				claimX: on(3), claimHX: on(4), rewriteX: on(5),
			}
			prefix := "REWRITE_"
			if f.updateX || f.claimX || f.claimHX || f.rewriteX {
				prefix += "X"
			}
			if on(6) {
				f.reclaim = &rk
				prefix += "R"
			}
			if !strings.HasSuffix(prefix, "_") {
				prefix += "_"
			}
			var want, got []string
			for h := 1; h <= depth; h++ {
				want = append(want, fmt.Sprintf("%s%d", prefix, h))
			}
			for _, s := range compile(f) {
				if strings.HasPrefix(s.Name, "REWRITE_") {
					got = append(got, s.Name)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s %+v: rewrites %v, want %v",
					name, f, got, want)
			}
		}
	}
}

// TestEveryC0PushIsMinimal runs every push of every 0xC0 script the option
// sets can compile through btcd's engine under MINIMALDATA. Comparing the two
// generators cannot find a shared encoding bug, and the golden vectors do not
// hold every variant, so this compiles the variants themselves.
func TestEveryC0PushIsMinimal(t *testing.T) {
	var op, tid, rk [32]byte
	op[0], tid[0], rk[0] = 0x11, 0xaa, 0x22
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	checked := make(map[string]bool)
	pushOK := func(push []byte) bool {
		prog := append(slices.Clone(push), txscript.OP_DROP, txscript.OP_1)
		vm, err := txscript.NewEngine(prog, tx, 0,
			txscript.ScriptVerifyMinimalData, nil, nil, 0, nil)
		return err == nil && vm.Execute() == nil
	}
	if pushOK([]byte{0x01, 0x81}) || !pushOK([]byte{txscript.OP_1NEGATE}) {
		t.Fatal("the engine does not enforce MINIMALDATA on pushes")
	}

	names := make(map[string]int)
	check := func(tier string, scripts []FullNamedScript) {
		for _, s := range scripts {
			raw := MustAssemble(s.Tokens, ModeC0)
			names[tier]++
			tk := txscript.MakeScriptTokenizer(0, raw)
			start := int32(0)
			for tk.Next() {
				push := raw[start:tk.ByteIndex()]
				start = tk.ByteIndex()
				if tk.Opcode() > txscript.OP_16 ||
					tk.Opcode() == txscript.OP_RESERVED ||
					checked[string(push)] {

					continue
				}
				if !pushOK(push) {
					t.Fatalf("%s %s: push %x is not minimal",
						tier, s.Name, push)
				}
				checked[string(push)] = true
			}
			if err := tk.Err(); err != nil {
				t.Fatalf("%s %s: %v", tier, s.Name, err)
			}
		}
	}

	// The depths cross every push-opcode edge for the loop counters; the
	// dust floors cross the sign-extension edges of a CScriptNum.
	for _, depth := range []int{2, 3, 8, 16, 17, 24} {
		check("MIN", MinTreeOptions{}.Scripts(depth))
		for bits := 0; bits < 16; bits++ {
			on := func(i int) bool { return bits&(1<<i) != 0 }
			var reclaim *[32]byte
			if on(1) {
				reclaim = &rk
			}
			dust := []uint64{0, 127, 128, 330, 32_767, 32_768}[bits%6]
			heights := []int{1, 2}
			check("MID", MidTreeOptions{
				OperatorKey: op, TreeID: tid, Sparse: on(0),
				JoinHeights: []int{0, 1}, ExitKs: []int{1, 2, 3},
				JoinKs: []int{2}, Tower: on(2), UpdateX: on(3),
				Claim: true, ClaimH: true, ClaimX: on(3),
				ClaimHX: on(3), Split: true, ClaimM: true,
				ClaimHM: true, EvictHeights: heights,
				RewriteHeights: heights, DetachHeights: []int{1},
				ReclaimKey: reclaim, DustMin: dust,
			}.Scripts(depth))
			check("CCV0", CCVTreeOptions{
				OperatorKey: op, TreeID: tid, C0: true,
				Sparse: on(0), JoinHeights: []int{0, 1},
				ExitKs: []int{1, 2, 3}, JoinKs: []int{2},
				Tower: on(2), UpdateX: on(3), Claim: true,
				ClaimH: true, ClaimX: on(3), ClaimHX: on(3),
				Split: true, ClaimM: true, ClaimHM: true,
				EvictHeights: heights, RewriteHeights: heights,
				DetachHeights: []int{1}, ReclaimKey: reclaim,
				DustMin: dust,
			}.Scripts(depth))
		}
	}
	t.Logf("%v scripts, %d distinct pushes", names, len(checked))
	for _, tier := range []string{"MIN", "MID", "CCV0"} {
		if names[tier] == 0 {
			t.Fatalf("no %s scripts compiled", tier)
		}
	}
	if !checked[string([]byte{txscript.OP_1NEGATE})] {
		t.Fatal("no script pushed -1, the value this check is for")
	}
}
