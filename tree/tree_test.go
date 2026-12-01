package tree

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vecNode struct {
	Hash string `json:"hash"`
	Sum  uint64 `json:"sum"`
}

type vecLeaf struct {
	Amount     uint64 `json:"amount"`
	ExitKey    string `json:"exit_key"`
	OwnerKey   string `json:"owner_key"`
	EvictorKey string `json:"evictor_key"`
	EvictAfter uint32 `json:"evict_after"`
	Nonce      uint32 `json:"nonce"`
	Seq        uint32 `json:"seq"`
	Serialized string `json:"serialized"`
	LeafHash   string `json:"leaf_hash"`
}

type vectors struct {
	EmptyNodes  []vecNode `json:"empty_nodes"`
	ExampleTree struct {
		Depth       int                `json:"depth"`
		Leaves      map[string]vecLeaf `json:"leaves"`
		Root        vecNode            `json:"root"`
		InternalKey string             `json:"internal_key"`
		MerkleRoot  string             `json:"merkle_root_placeholder"`
		Creation    struct {
			Txid string `json:"txid"`
			Vout uint32 `json:"vout"`
		} `json:"creation_outpoint"`
		TreeID       string `json:"tree_id"`
		OutputKey    string `json:"output_key"`
		ScriptPubKey string `json:"scriptPubKey"`
		Paths        map[string][]struct {
			Dir     int     `json:"dir"`
			Sibling vecNode `json:"sibling"`
			Sc      string  `json:"sc"`
		} `json:"paths"`
	} `json:"example_tree"`
	TransitionExit struct {
		Slot        uint64  `json:"slot"`
		NewRoot     vecNode `json:"new_root"`
		LeafBody    string  `json:"leaf_body"`
		ExitAuthMsg string  `json:"exit_auth_msg"`
	} `json:"transition_exit"`
	TransitionClaim struct {
		SourceSlot     uint64  `json:"source_slot"`
		ClaimSlot      uint64  `json:"claim_slot"`
		ClaimLeaf      vecLeaf `json:"claim_leaf"`
		SourceLeafBody string  `json:"source_leaf_body"`
		VoucherMsg     string  `json:"voucher_msg"`
		Preimage       string  `json:"preimage"`
		PaymentHash    string  `json:"payment_hash"`
		VoucherHMsg    string  `json:"voucher_h_msg"`
	} `json:"transition_claim"`
	SparseExample struct {
		Depth     int               `json:"depth"`
		Positions map[string]uint64 `json:"positions"`
	} `json:"sparse_example"`
}

func mustHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad hex32 %q", s)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func leafFromVec(t *testing.T, v vecLeaf) *Leaf {
	return &Leaf{Amount: v.Amount, ExitKey: mustHex32(t, v.ExitKey), OwnerKey: mustHex32(t, v.OwnerKey),
		EvictorKey: mustHex32(t, v.EvictorKey), EvictAfter: v.EvictAfter, Nonce: v.Nonce, Seq: v.Seq}
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	b, err := os.ReadFile("../spec/test-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func TestEmptyNodes(t *testing.T) {
	v := loadVectors(t)
	for h, n := range v.EmptyNodes {
		got := EmptyNode(h)
		if hex.EncodeToString(got.Hash[:]) != n.Hash || got.Sum != n.Sum {
			t.Fatalf("E_%d mismatch: got %x want %s", h, got.Hash, n.Hash)
		}
	}
}

func TestLeafAndTreeVectors(t *testing.T) {
	v := loadVectors(t)
	ex := v.ExampleTree
	tr := New(ex.Depth)
	for slot, lv := range ex.Leaves {
		l := leafFromVec(t, lv)
		if hex.EncodeToString(l.Serialize()) != lv.Serialized {
			t.Fatalf("leaf %s serialization mismatch", slot)
		}
		h := l.Hash()
		if hex.EncodeToString(h[:]) != lv.LeafHash {
			t.Fatalf("leaf %s hash mismatch", slot)
		}
		var pos uint64
		for _, c := range slot {
			pos = pos*10 + uint64(c-'0')
		}
		tr.Leaves[pos] = l
	}
	root := tr.Root()
	if hex.EncodeToString(root.Hash[:]) != ex.Root.Hash || root.Sum != ex.Root.Sum {
		t.Fatalf("root mismatch: %x/%d", root.Hash, root.Sum)
	}
	for slot, steps := range ex.Paths {
		var pos uint64
		for _, c := range slot {
			pos = pos*10 + uint64(c-'0')
		}
		path := tr.Path(pos, 0)
		if len(path) != len(steps) {
			t.Fatalf("path %s length", slot)
		}
		for k, s := range steps {
			if (path[k].Dir != (s.Dir == 1)) || hex.EncodeToString(path[k].Sibling.Encode()) != s.Sc {
				t.Fatalf("path %s level %d mismatch", slot, k)
			}
		}
		if folded, err := Fold(tr.Leaves[pos].Node(), path); err != nil || folded != root {
			t.Fatalf("fold %s != root (%v)", slot, err)
		}
	}
	// exit transition: fold E_0 over bob's path gives the new root
	path := tr.Path(v.TransitionExit.Slot, 0)
	nr, err := Fold(EmptyLeaf, path)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(nr.Hash[:]) != v.TransitionExit.NewRoot.Hash || nr.Sum != v.TransitionExit.NewRoot.Sum {
		t.Fatalf("exit new root mismatch")
	}
	// taproot binding
	rootHash := mustHex32(t, ex.Root.Hash)
	ik, err := InternalKey(rootHash)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(ik.SerializeCompressed()) != ex.InternalKey {
		t.Fatalf("internal key mismatch: %x", ik.SerializeCompressed())
	}
	spk, err := ScriptPubKey(rootHash, mustHex32(t, ex.MerkleRoot))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(spk) != ex.ScriptPubKey {
		t.Fatalf("scriptPubKey mismatch: %x", spk)
	}
	// tree_id (spec 6.2): the RECOMMENDED derivation from the creation
	// outpoint, which the voucher messages below bind in place of m.
	treeID := TreeID(mustHex32(t, ex.Creation.Txid), ex.Creation.Vout)
	if hex.EncodeToString(treeID[:]) != ex.TreeID {
		t.Fatalf("tree_id mismatch: %x", treeID)
	}
	// voucher message, over the source leaf's body (spec 7.5): the 108
	// bytes after the amount, so that an amount-only REWRITE_h top-up of
	// the source does not void the voucher.
	src := tr.Leaves[v.TransitionClaim.SourceSlot]
	claim := leafFromVec(t, v.TransitionClaim.ClaimLeaf)
	if hex.EncodeToString(src.Body()) != v.TransitionClaim.SourceLeafBody {
		t.Fatalf("source leaf body mismatch: %x", src.Body())
	}
	if len(src.Body()) != LeafBodyLen {
		t.Fatalf("leaf body is %d bytes, want %d", len(src.Body()), LeafBodyLen)
	}
	vm := VoucherMsg(treeID, src, claim)
	if hex.EncodeToString(vm[:]) != v.TransitionClaim.VoucherMsg {
		t.Fatalf("voucher msg mismatch")
	}
	topped := *src
	topped.Amount++
	if VoucherMsg(treeID, &topped, claim) != vm {
		t.Fatalf("voucher msg changed with an amount-only increase of the source")
	}
	advanced := *src
	advanced.Seq++
	if VoucherMsg(treeID, &advanced, claim) == vm {
		t.Fatalf("voucher msg did not change with the source's seq")
	}
	// exit authorisation (spec 7.2 rule 7), over the exiting leaf's body.
	exiting := tr.Leaves[v.TransitionExit.Slot]
	if hex.EncodeToString(exiting.Body()) != v.TransitionExit.LeafBody {
		t.Fatalf("exit leaf body mismatch: %x", exiting.Body())
	}
	am := ExitAuthMsg(treeID, exiting)
	if hex.EncodeToString(am[:]) != v.TransitionExit.ExitAuthMsg {
		t.Fatalf("exit authorisation msg mismatch")
	}
	toppedExit := *exiting
	toppedExit.Amount++
	if ExitAuthMsg(treeID, &toppedExit) != am {
		t.Fatalf("exit authorisation changed with an amount-only increase")
	}
	// hash-locked voucher message (spec 7.5.1): the payment hash in the
	// vector must be SHA256 of the vector's preimage, and the message must
	// match the reference implementation's.
	pre := mustHex32(t, v.TransitionClaim.Preimage)
	ph := sha256.Sum256(pre[:])
	if hex.EncodeToString(ph[:]) != v.TransitionClaim.PaymentHash {
		t.Fatalf("payment hash is not SHA256(preimage)")
	}
	vmh := VoucherHMsg(treeID, src, claim, ph)
	if hex.EncodeToString(vmh[:]) != v.TransitionClaim.VoucherHMsg {
		t.Fatalf("hash-locked voucher msg mismatch")
	}
	if vmh == vm {
		t.Fatalf("voucher tags collide: plain and hash-locked messages are equal")
	}
	// sparse positions
	for _, lv := range ex.Leaves {
		l := leafFromVec(t, lv)
		key := lv.OwnerKey[:16]
		if want, ok := v.SparseExample.Positions[key]; ok {
			if got := l.Position(v.SparseExample.Depth); got != want {
				t.Fatalf("sparse position for %s: got %d want %d", key, got, want)
			}
		}
	}
}

// TestPosLoMinimalDepth is the probe of design/audit/go.md G6: the MID
// sparse scripts compare the D-bit direction accumulator with all 32 bits
// of pos_lo, so a usable nonce needs pos_lo < 2^D as well as a minimal
// positive CScriptNum. The expectations are tools/layertree_mid.py
// pos_ok(leaf, depth) over the owner key 0x02 * 32 and the first nonces:
// at D = 28 nonce 0 (pos_lo 0x60ba96d4) is minimal but out of range, which
// the old depth-free rule accepted; at D = 31 the two rules coincide.
func TestPosLoMinimalDepth(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = 0x02
	}
	leaf := func(nonce uint32) *Leaf {
		return &Leaf{OwnerKey: key, Nonce: nonce}
	}

	// Pin the hash the rule is applied to.
	h := leaf(0).PosHash()
	if got := binary.LittleEndian.Uint32(h[:4]); got != 0x60ba96d4 {
		t.Fatalf("pos_lo of nonce 0 = %#x, want 0x60ba96d4", got)
	}
	h = leaf(27).PosHash()
	if got := binary.LittleEndian.Uint32(h[:4]); got != 0x0d1686ef {
		t.Fatalf("pos_lo of nonce 27 = %#x, want 0x0d1686ef", got)
	}

	cases := []struct {
		nonce uint32
		depth int
		want  bool
	}{
		// Minimal, but at or above 2^28.
		{0, 28, false}, {1, 28, false}, {3, 28, false},
		// Minimal and below 2^28.
		{27, 28, true}, {43, 28, true}, {65, 28, true},
		// At D = 31 the range condition is implied by the top bit.
		{0, 31, true}, {1, 31, true}, {27, 31, true},
		// Not minimal (top bit set) at any depth.
		{2, 28, false}, {2, 31, false}, {4, 31, false},
		// Outside the 24 <= D <= 31 band of spec 4.5 (and at D = 24 nonce 27
		// is at or above 2^24).
		{27, 23, false}, {27, 24, false}, {27, 32, false},
	}
	for _, c := range cases {
		if got := leaf(c.nonce).PosLoMinimal(c.depth); got != c.want {
			t.Errorf("PosLoMinimal(nonce %d, D = %d) = %v, want %v",
				c.nonce, c.depth, got, c.want)
		}
	}

	// Sign-extension case on [2^23, 2^24): h[3] == 0x00 with h[2]&0x80 != 0
	// is a canonically minimal 4-byte positive CScriptNum (0x00 is the
	// mandatory positive sign-extension byte), so it is valid at every
	// depth in [24, 31] and rejected outside [24, 31]. By contrast,
	// h[3] == 0x00 with h[2]&0x80 == 0 has a non-minimal trailing zero byte
	// and is rejected at every depth.
	var signExtNonce, nonMinZeroNonce uint32
	var foundSignExt, foundNonMin bool
	for n := uint32(0); n < 100_000 && (!foundSignExt || !foundNonMin); n++ {
		ph := leaf(n).PosHash()
		if !foundSignExt && ph[3] == 0 && ph[2]&0x80 != 0 {
			signExtNonce, foundSignExt = n, true
		}
		if !foundNonMin && ph[3] == 0 && ph[2]&0x80 == 0 &&
			(ph[0]|ph[1]|ph[2]) != 0 {
			nonMinZeroNonce, foundNonMin = n, true
		}
	}
	if !foundSignExt || !foundNonMin {
		t.Fatal("failed to find sign-extended and non-minimal pos_lo nonces")
	}
	for _, d := range []int{24, 25, 28, 31} {
		if !leaf(signExtNonce).PosLoMinimal(d) {
			t.Errorf("PosLoMinimal(sign-ext nonce %d, D = %d) = false, want true",
				signExtNonce, d)
		}
		if leaf(nonMinZeroNonce).PosLoMinimal(d) {
			t.Errorf("PosLoMinimal(non-minimal nonce %d, D = %d) = true, want false",
				nonMinZeroNonce, d)
		}
	}
	for _, d := range []int{0, 23, 32, 64} {
		if leaf(signExtNonce).PosLoMinimal(d) {
			t.Errorf("PosLoMinimal(sign-ext nonce %d, D = %d) = true, want false",
				signExtNonce, d)
		}
	}
}

// TestDepth64SparseTree verifies that D = 64 sparse trees compute roots,
// subtrees and paths across the entire [0, 2^64 - 1] position range without
// 64-bit shift overflow (1 << 64 or (index + 1) << height wrapping to 0).
func TestDepth64SparseTree(t *testing.T) {
	tr := New(64)
	if got := tr.Root(); got != EmptyNode(64) {
		t.Fatalf("empty D=64 root = %+v, want EmptyNode(64)", got)
	}

	var key [32]byte
	for i := range key {
		key[i] = 0x02
	}
	mk := func(amount uint64, nonce uint32) *Leaf {
		return &Leaf{
			Amount: amount, ExitKey: key, OwnerKey: key,
			EvictorKey: key, EvictAfter: 800_000, Nonce: nonce,
		}
	}

	posLeft := uint64(5)
	posRightLo := uint64(1) << 63
	posRightMax := ^uint64(0)
	tr.Leaves[posLeft] = mk(10_000, 1)
	tr.Leaves[posRightLo] = mk(25_000, 2)
	tr.Leaves[posRightMax] = mk(40_000, 3)

	root := tr.Root()
	if want := uint64(75_000); root.Sum != want {
		t.Fatalf("D=64 root sum = %d, want %d", root.Sum, want)
	}
	leftHalf := tr.Subtree(63, 0)
	rightHalf := tr.Subtree(63, 1)
	if leftHalf.Sum != 10_000 || rightHalf.Sum != 65_000 {
		t.Fatalf("D=64 halves = (%d, %d), want (10000, 65000)",
			leftHalf.Sum, rightHalf.Sum)
	}
	if Parent(leftHalf, rightHalf) != root {
		t.Fatal("Parent(Subtree(63,0), Subtree(63,1)) != Root()")
	}
	topPair := tr.Subtree(1, posRightMax>>1)
	if topPair.Sum != 40_000 || topPair != Parent(EmptyLeaf, tr.Leaves[posRightMax].Node()) {
		t.Fatalf("rightmost height-1 subtree mismatch: %+v", topPair)
	}
	if tr.Subtree(63, 2) != EmptyNode(63) || tr.Subtree(64, 1) != EmptyNode(64) {
		t.Fatal("out-of-range subtrees at D=64 did not return EmptyNode")
	}

	for _, pos := range []uint64{posLeft, posRightLo, posRightMax} {
		path := tr.Path(pos, 0)
		if len(path) != 64 {
			t.Fatalf("pos %d: path len = %d, want 64", pos, len(path))
		}
		folded, err := Fold(tr.Leaves[pos].Node(), path)
		if err != nil {
			t.Fatalf("pos %d: Fold: %v", pos, err)
		}
		if folded != root {
			t.Fatalf("pos %d: folded %+v != root %+v", pos, folded, root)
		}
	}
}

// TestFoldRejectsOverflow is the probe of design/audit/go.md G1: a sibling
// whose sum is 2^64 - a + s folds with a leaf of amount a to a parent of
// sum s under wrapping arithmetic, which the Python reference (le64) and
// the FULL scripts both reject. Fold must fail on the carry.
func TestFoldRejectsOverflow(t *testing.T) {
	const amount = uint64(100_000_000)
	leaf := Node{Hash: sha256.Sum256([]byte("member")), Sum: amount}
	fake := Node{
		Hash: sha256.Sum256([]byte("fake")),
		Sum:  ^uint64(0) - amount + 1 + 330,
	}
	path := []PathStep{{Dir: false, Sibling: fake}}

	if _, err := Fold(leaf, path); err == nil {
		t.Fatalf("Fold accepted a path whose sum wraps past 2^64")
	}
	if _, err := AddSum(^uint64(0), 1); err == nil {
		t.Fatalf("AddSum accepted a carry")
	}
	if got, err := AddSum(^uint64(0)-1, 1); err != nil || got != ^uint64(0) {
		t.Fatalf("AddSum rejected 2^64 - 1: %v", err)
	}
}
