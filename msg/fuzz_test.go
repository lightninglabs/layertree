package msg

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/btcsuite/btcd/wire"

	"github.com/roasbeef/layertree/script"
	"github.com/roasbeef/layertree/tree"
)

// wireMessages has one valid, fully populated value of every wire message.
func wireMessages(tb testing.TB) []chanMessage {
	tb.Helper()
	open := testOpen()
	id := open.ChanID()

	op := wire.OutPoint{Hash: [32]byte{0xaa}, Index: 3}
	bound := wire.NewMsgTx(script.ChanTxVersion)
	bound.AddTxIn(wire.NewTxIn(&op, nil, wire.TxWitness{make([]byte, 64)}))
	bound.AddTxOut(wire.NewTxOut(1_000, make([]byte, 34)))
	bound.LockTime = script.ChanStateBase + 5
	var boundTx bytes.Buffer
	if err := bound.Serialize(&boundTx); err != nil {
		tb.Fatal(err)
	}
	unsigned := wire.NewMsgTx(2)
	unsigned.AddTxIn(wire.NewTxIn(&op, nil, nil))
	unsigned.AddTxOut(wire.NewTxOut(1_000, make([]byte, 34)))
	var unsignedTx bytes.Buffer
	if err := unsigned.Serialize(&unsignedTx); err != nil {
		tb.Fatal(err)
	}

	leaf := tree.Leaf{
		Amount: 5_000, ExitKey: open.PChan, OwnerKey: open.OwnerKey,
		EvictorKey: open.OwnerKey, EvictAfter: 800_000, Nonce: 7, Seq: 1,
	}
	tr := tree.New(10)
	tr.Leaves[1], tr.Leaves[900] = &leaf, &leaf
	graft := NewProof(tr.Path(8, 3), 10, 3, 8)
	sub := tree.New(3)
	sub.Leaves[0], sub.Leaves[5] = &leaf, &leaf
	htlc := Htlc{
		ID: 3, Offerer: OfferedByCounterparty, Amount: 60_000,
		PaymentHash: [32]byte{9}, CltvExpiry: 800_400,
	}

	return []chanMessage{
		open,
		&StateProposal{
			ChanID: id, StateNum: 5, BalanceU: 500_000,
			BalanceV: 440_000, Htlcs: []Htlc{htlc},
		},
		&StateSig{
			ChanID: id, StateNum: 5, Role: RoleUpdate,
			PartialSig: [32]byte{0x11}, NextNonce: testPubNonce(),
		},
		&HtlcAdd{ChanID: id, Htlc: htlc},
		&HtlcFulfill{ChanID: id, HtlcID: 3, Preimage: [32]byte{9}},
		&HtlcFail{ChanID: id, HtlcID: 4, Reason: []byte("too soon")},
		&RebindAnnounce{
			ChanID: id, Outpoint: op, StateNum: 5,
			BoundTx: boundTx.Bytes(),
		},
		&SpliceProposal{
			ChanID: id, NewCapacity: 1_500_000, NewEpoch: 1,
			BalanceU: 600_000, BalanceV: 900_000,
		},
		graft,
		&Voucher{
			TreeID: [32]byte{1}, SourceLeaf: leaf, ClaimLeaf: leaf,
			Sig: [64]byte{1},
		},
		&JoinOffer{
			TaptreeRoot: [32]byte{1}, RootHash: [32]byte{2},
			Total: 10_000, Leaf: leaf,
			SubtreePath: NewProof(sub.Path(0, 0), 3, 0, 0),
			GraftPath:   graft, NewNode: sub.Root(),
			UnsignedTx: unsignedTx.Bytes(),
		},
	}
}

func encodeMsg(tb testing.TB, m chanMessage) []byte {
	tb.Helper()
	var buf bytes.Buffer
	if err := m.Encode(&buf); err != nil {
		tb.Fatalf("%T: encode: %v", m, err)
	}
	return buf.Bytes()
}

// checkDecode decodes data as kind's type and checks what every caller relies
// on, whether data came from a peer or from a fuzzer.
func checkDecode(tb testing.TB, kind chanMessage, data []byte) (ok bool) {
	tb.Helper()
	fresh := func() chanMessage {
		return reflect.New(reflect.TypeOf(kind).Elem()).Interface().(chanMessage)
	}

	got := fresh()
	err := got.Decode(bytes.NewReader(data))

	// The result must not depend on what the receiver held before. A
	// populated receiver is how one peer's fields reach another's message.
	reused := fresh()
	seed := encodeMsg(tb, kind)
	if err := reused.Decode(bytes.NewReader(seed)); err != nil {
		tb.Fatalf("%T: seed: %v", kind, err)
	}
	if errReused := reused.Decode(bytes.NewReader(data)); (errReused == nil) != (err == nil) {
		tb.Fatalf("%T: fresh %v, reused %v", kind, err, errReused)
	}
	if !reflect.DeepEqual(got, reused) {
		tb.Fatalf("%T kept old fields:\n fresh  %+v\n reused %+v",
			kind, got, reused)
	}
	if err != nil {
		if !reflect.DeepEqual(got, fresh()) {
			tb.Fatalf("%T: a failed decode left %+v", kind, got)
		}
		return false
	}

	// What was accepted can be sent on, and means the same thing.
	again := fresh()
	if err := again.Decode(bytes.NewReader(encodeMsg(tb, got))); err != nil {
		tb.Fatalf("%T: cannot decode its own encoding: %v", kind, err)
	}
	if !reflect.DeepEqual(got, again) {
		tb.Fatalf("%T changed in a round trip:\n %+v\n %+v", kind, got, again)
	}
	return true
}

// TestDecodersOnDamagedMessages applies every truncation and every single-byte
// change of each record header and body to every message.
func TestDecodersOnDamagedMessages(t *testing.T) {
	for _, m := range wireMessages(t) {
		data := encodeMsg(t, m)
		if !checkDecode(t, m, data) {
			t.Fatalf("%T: valid message refused", m)
		}
		if checkDecode(t, m, nil) {
			t.Fatalf("%T: empty message accepted", m)
		}
		for n := range data {
			checkDecode(t, m, data[:n])
			for _, x := range []byte{0x01, 0x80, 0xff} {
				bad := bytes.Clone(data)
				bad[n] ^= x
				checkDecode(t, m, bad)
			}
		}
	}
}

// FuzzDecoders fuzzes every decoder. kind picks the message. Run it with
// go test ./msg -fuzz FuzzDecoders.
func FuzzDecoders(f *testing.F) {
	kinds := wireMessages(f)
	for i, m := range kinds {
		data := encodeMsg(f, m)
		f.Add(uint8(i), data)
		f.Add(uint8(i), data[:len(data)/2])
		f.Add(uint8(i), []byte{})
	}
	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
		checkDecode(t, kinds[int(kind)%len(kinds)], data)
	})
}
