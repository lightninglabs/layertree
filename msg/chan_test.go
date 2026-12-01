package msg

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"reflect"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/roasbeef/layertree/script"
	"github.com/roasbeef/layertree/tree"
)

// chanMessage is the Encode/Decode pair every channel message implements.
type chanMessage interface {
	Encode(w io.Writer) error
	Decode(r io.Reader) error
}

func testOpen() *ChanOpen {
	privP, _ := btcec.PrivKeyFromBytes([]byte("channel-leaf P_chan test key 32b"))
	privO, _ := btcec.PrivKeyFromBytes([]byte("channel-leaf owner! test key 32b"))
	var pChan, ownerKey [32]byte
	copy(pChan[:], schnorr.SerializePubKey(privP.PubKey()))
	copy(ownerKey[:], schnorr.SerializePubKey(privO.PubKey()))

	return &ChanOpen{
		TreeID:     [32]byte{1},
		OwnerKey:   ownerKey,
		Nonce:      7,
		PChan:      pChan,
		Capacity:   1_000_000,
		CsvDelay:   144,
		BalanceU:   600_000,
		BalanceV:   400_000,
		EvictAfter: 0,
		DustChan:   DustP2TR,
	}
}

func testPubNonce() [PubNonceLen]byte {
	_, pub1 := btcec.PrivKeyFromBytes([]byte("channel-leaf test nonce point 1!"))
	_, pub2 := btcec.PrivKeyFromBytes([]byte("channel-leaf test nonce point 2!"))
	var nonce [PubNonceLen]byte
	copy(nonce[:33], pub1.SerializeCompressed())
	copy(nonce[33:], pub2.SerializeCompressed())
	return nonce
}

func TestChanMessagesRoundTrip(t *testing.T) {
	open := testOpen()
	id := open.ChanID()
	preimage := [32]byte{9}
	ph := sha256.Sum256(preimage[:])

	bound := wire.NewMsgTx(script.ChanTxVersion)
	op := wire.OutPoint{Hash: [32]byte{0xaa}, Index: 3}
	bound.AddTxIn(wire.NewTxIn(&op, nil, wire.TxWitness{make([]byte, 64)}))
	bound.TxIn[0].Sequence = script.ChanUpdateSequence
	bound.AddTxOut(wire.NewTxOut(1_000_000, make([]byte, 34)))
	bound.AddTxOut(wire.NewTxOut(0, script.P2ASpk))
	bound.LockTime = script.ChanStateBase + 5
	var boundBuf bytes.Buffer
	if err := bound.Serialize(&boundBuf); err != nil {
		t.Fatal(err)
	}

	sig := &StateSig{
		ChanID: id, StateNum: 5, Role: RoleUpdate,
		NextNonce: testPubNonce(),
	}
	sig.PartialSig[0] = 0x11

	cases := []struct {
		name    string
		in, out chanMessage
	}{
		{"ChanOpen", open, &ChanOpen{}},
		{"StateProposal", &StateProposal{
			ChanID: id, StateNum: 5, BalanceU: 500_000,
			BalanceV: 400_000, Htlcs: []Htlc{
				{ID: 1, Offerer: OfferedByOwner, Amount: 60_000,
					PaymentHash: ph, CltvExpiry: 800_400},
				{ID: 2, Offerer: OfferedByCounterparty,
					Amount: 40_000, CltvExpiry: 800_500},
			},
		}, &StateProposal{}},
		{"StateSig", sig, &StateSig{}},
		{"HtlcAdd", &HtlcAdd{ChanID: id, Htlc: Htlc{
			ID: 3, Offerer: OfferedByCounterparty, Amount: 1,
			PaymentHash: ph, CltvExpiry: 900_000,
		}}, &HtlcAdd{}},
		{"HtlcFulfill", &HtlcFulfill{ChanID: id, HtlcID: 3,
			Preimage: preimage}, &HtlcFulfill{}},
		{"HtlcFail", &HtlcFail{ChanID: id, HtlcID: 4,
			Reason: []byte("expiry too soon")}, &HtlcFail{}},
		{"RebindAnnounce", &RebindAnnounce{ChanID: id, Outpoint: op,
			StateNum: 5, BoundTx: boundBuf.Bytes()},
			&RebindAnnounce{}},
		{"RebindAnnounce/no tx", &RebindAnnounce{ChanID: id,
			Outpoint: op, StateNum: 5}, &RebindAnnounce{}},
		{"SpliceProposal", &SpliceProposal{ChanID: id,
			NewCapacity: 1_500_000, NewEpoch: 1, BalanceU: 600_000,
			BalanceV: 900_000}, &SpliceProposal{}},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		if err := tc.in.Encode(&buf); err != nil {
			t.Fatalf("%s: encode: %v", tc.name, err)
		}
		if err := tc.out.Decode(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		if !reflect.DeepEqual(tc.in, tc.out) {
			t.Errorf("%s: round trip mismatch\n in  %+v\n out %+v",
				tc.name, tc.in, tc.out)
		}
	}
}

func TestChanMessageValidation(t *testing.T) {
	open := testOpen()
	if err := open.Validate(); err != nil {
		t.Fatalf("valid open rejected: %v", err)
	}
	bad := *open
	bad.BalanceV++
	if bad.Validate() == nil {
		t.Error("open with balances above capacity accepted")
	}
	bad = *open
	bad.EvictAfter = script.ChanStateBase
	if bad.Validate() == nil {
		t.Error("open with a timestamp evict_after accepted")
	}
	bad = *open
	bad.DustChan = DustP2TR - 1
	if bad.Validate() == nil {
		t.Error("open with dust_chan below the P2TR threshold accepted")
	}

	// chan_id matches the script package and changes with the epoch.
	if open.ChanID() != open.Params().ChanID() {
		t.Error("ChanOpen.ChanID differs from script.ChanParams")
	}

	// C.2.2: chan_id binds the host tree's tree_id, so the same channel
	// parameters under another lineage name another channel.
	other := *open
	other.TreeID[0] ^= 1
	if other.ChanID() == open.ChanID() {
		t.Error("chan_id does not commit tree_id")
	}

	// A state pays out at most the capacity, the remainder being the
	// anchor's value (C.3.4).
	id := open.ChanID()
	st := &StateProposal{ChanID: id, StateNum: 1, BalanceU: 500_000,
		BalanceV: 400_000, Htlcs: []Htlc{{ID: 1, Amount: 100_000,
			CltvExpiry: 800_300}}}
	if err := st.Validate(open, script.ModeC2); err != nil {
		t.Errorf("valid state rejected: %v", err)
	}
	if a, _ := st.Anchor(open.Capacity); a != 0 {
		t.Errorf("anchor of an untrimmed state is %d, want 0", a)
	}
	st.Htlcs[0].Amount++
	if st.Validate(open, script.ModeC2) == nil {
		t.Error("state paying more than capacity accepted")
	}
	st.Htlcs[0].Amount = ^uint64(0)
	if st.Validate(open, script.ModeC2) == nil {
		t.Error("overflowing state accepted")
	}
	if (&StateProposal{ChanID: id, StateNum: 0,
		BalanceU: open.Capacity}).Validate(open, script.ModeC2) == nil {

		t.Error("state 0 accepted")
	}

	// C.3.4: a sub-dust balance or HTLC output is not a settlement output.
	// It is omitted, which is a zero balance, and its value is the
	// anchor's.
	dust := &StateProposal{ChanID: id, StateNum: 1,
		BalanceU: open.Capacity - 329, BalanceV: 329}
	if dust.Validate(open, script.ModeC2) == nil {
		t.Error("state with a 329-sat balance output accepted")
	}
	dust.BalanceV = 0
	if err := dust.Validate(open, script.ModeC2); err != nil {
		t.Errorf("state with the 329 sat trimmed into the anchor "+
			"rejected: %v", err)
	}
	if a, _ := dust.Anchor(open.Capacity); a != 329 {
		t.Errorf("anchor carries %d, want the trimmed 329", a)
	}
	dust.Htlcs = []Htlc{{ID: 1, Amount: 200, CltvExpiry: 800_300}}
	dust.BalanceU -= 200
	if dust.Validate(open, script.ModeC2) == nil {
		t.Error("state with a 200-sat HTLC output accepted")
	}
	single := &StateProposal{ChanID: id, StateNum: 1, BalanceU: open.Capacity}
	if err := single.Validate(open, script.ModeC2); err != nil {
		t.Errorf("single-funded state 1 rejected: %v", err)
	}

	// C.7: under 0xC0 a settlement collation must fit 488 bytes, so at
	// most seven HTLC outputs beside two balance outputs; FULL has no
	// such limit.
	wide := &StateProposal{ChanID: id, StateNum: 1,
		BalanceU: open.Capacity - 9_000, BalanceV: 1_000}
	for i := range 8 {
		wide.Htlcs = append(wide.Htlcs, Htlc{
			ID: uint64(i + 1), Amount: 1_000, CltvExpiry: 800_300,
		})
	}
	if n := wide.SettleCollationLen(); n != 156+43*8 {
		t.Errorf("collation of 8 HTLCs is %d bytes, want %d", n, 156+43*8)
	}
	if wide.Validate(open, script.ModeC0) == nil {
		t.Error("state with eight HTLC outputs accepted under 0xC0")
	}
	if err := wide.Validate(open, script.ModeC2); err != nil {
		t.Errorf("state with eight HTLC outputs rejected under 0xC2: %v",
			err)
	}
	wide.Htlcs = wide.Htlcs[:7]
	wide.BalanceU += 1_000
	if err := wide.Validate(open, script.ModeC0); err != nil {
		t.Errorf("state with seven HTLC outputs rejected under 0xC0: %v",
			err)
	}

	// A zero balance is an omitted output (C.3.4), so eight HTLC outputs
	// beside one balance collate to 70 + 43*9 = 457 bytes and fit 0xC0
	// (design/audit/go.md G7a).
	lone := &StateProposal{ChanID: id, StateNum: 1,
		BalanceU: open.Capacity - 8_000}
	for i := range 8 {
		lone.Htlcs = append(lone.Htlcs, Htlc{
			ID: uint64(i + 1), Amount: 1_000, CltvExpiry: 800_300,
		})
	}
	if n := lone.SettleCollationLen(); n != 457 {
		t.Errorf("collation of one balance and 8 HTLCs is %d bytes, "+
			"want 457", n)
	}
	if err := lone.Validate(open, script.ModeC0); err != nil {
		t.Errorf("single-balance state with eight HTLC outputs "+
			"rejected under 0xC0: %v", err)
	}
	lone.Htlcs = append(lone.Htlcs, Htlc{
		ID: 9, Amount: 1_000, CltvExpiry: 800_300,
	})
	lone.BalanceU -= 1_000
	if lone.Validate(open, script.ModeC0) == nil {
		t.Error("single-balance state with nine HTLC outputs (500 " +
			"bytes) accepted under 0xC0")
	}

	// Fulfil checks the preimage against the payment hash.
	f := &HtlcFulfill{Preimage: [32]byte{9}}
	if !f.Verify(sha256.Sum256(f.Preimage[:])) || f.Verify([32]byte{}) {
		t.Error("HtlcFulfill.Verify")
	}

	// C.4.4: the cltv_expiry budget, measured from the tip or from the
	// lease, whichever is later (C.6.4).
	add := &HtlcAdd{Htlc: Htlc{CltvExpiry: 800_221}}
	if add.CheckDeadline(800_000, 0, 221) != nil {
		t.Error("HTLC at exactly the budget rejected")
	}
	if add.CheckDeadline(800_001, 0, 221) == nil {
		t.Error("HTLC below the budget accepted")
	}
	if add.CheckDeadline(800_000, 799_000, 221) != nil {
		t.Error("HTLC under a lease already passed rejected")
	}
	if add.CheckDeadline(800_000, 800_001, 221) == nil {
		t.Error("HTLC expiring before evict_after plus the budget accepted")
	}
	if add.CheckDeadline(100, 800_000, 221) != nil {
		t.Error("HTLC expiring at evict_after plus the budget rejected")
	}

	// C.5.2: a splice advances the epoch and yields a new chan_id.
	sp := &SpliceProposal{ChanID: open.ChanID(), NewCapacity: 1_500_000,
		NewEpoch: 1, BalanceU: 600_000, BalanceV: 900_000}
	next, err := sp.Apply(open)
	if err != nil {
		t.Fatalf("splice rejected: %v", err)
	}
	if next.ChanID() == open.ChanID() {
		t.Error("splice kept chan_id")
	}
	k0, err := open.Params().ChanExitKey(script.ModeC2)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := next.Params().ChanExitKey(script.ModeC2)
	if err != nil {
		t.Fatal(err)
	}
	if k0 == k1 {
		t.Error("splice kept exit_key (C.5.2 rule 1)")
	}
	sp.NewEpoch = 2
	if _, err := sp.Apply(open); err == nil {
		t.Error("splice skipping an epoch accepted")
	}
	sp.NewEpoch, sp.ChanID = 1, [32]byte{}
	if _, err := sp.Apply(open); err == nil {
		t.Error("splice for another channel accepted")
	}

	// A rebind announcement whose transaction spends another outpoint, or
	// is not update_n, is rejected.
	tx := wire.NewMsgTx(script.ChanTxVersion)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 1}, nil, nil))
	tx.LockTime = script.ChanStateBase + 5
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	for _, a := range []*RebindAnnounce{
		{Outpoint: wire.OutPoint{Index: 2}, StateNum: 5, BoundTx: buf.Bytes()},
		{Outpoint: wire.OutPoint{Index: 1}, StateNum: 4, BoundTx: buf.Bytes()},
	} {
		var enc bytes.Buffer
		if err := a.Encode(&enc); err != nil {
			t.Fatal(err)
		}
		if (&RebindAnnounce{}).Decode(&enc) == nil {
			t.Errorf("inconsistent rebind announcement accepted: %+v",
				a.Outpoint)
		}
	}
}

// TestSigningRoundOrder checks C.3.6: settle_n before update_n, and no
// update partial signature leaves before the counterparty's settle partial
// signature has arrived.
func TestSigningRoundOrder(t *testing.T) {
	id := testOpen().ChanID()
	mk := func(role SigRole) *StateSig {
		return &StateSig{ChanID: id, StateNum: 2, Role: role}
	}

	r := &SigningRound{
		ChanID: id, StateNum: 2, Journal: testJournal(t),
	}
	if err := r.Send(mk(RoleUpdate), testUse(RoleUpdate)); !errors.Is(err, ErrSigningOrder) {
		t.Errorf("update sent first: %v", err)
	}
	if err := r.Send(mk(RoleSettle), testUse(RoleSettle)); err != nil {
		t.Fatal(err)
	}
	if err := r.Receive(mk(RoleUpdate)); !errors.Is(err, ErrSigningOrder) {
		t.Errorf("update received before settle: %v", err)
	}
	if err := r.Send(mk(RoleUpdate), testUse(RoleUpdate)); !errors.Is(err, ErrSigningOrder) {
		t.Errorf("update sent before the counterparty's settle: %v", err)
	}
	if err := r.Receive(mk(RoleSettle)); err != nil {
		t.Fatal(err)
	}
	if r.Complete() {
		t.Error("complete without update signatures")
	}
	if err := r.Send(mk(RoleUpdate), testUse(RoleUpdate)); err != nil {
		t.Fatal(err)
	}
	if err := r.Receive(mk(RoleUpdate)); err != nil {
		t.Fatal(err)
	}
	if !r.Complete() {
		t.Error("round not complete after all four signatures")
	}
	other := mk(RoleSettle)
	other.StateNum = 3
	if r.Receive(other) == nil {
		t.Error("signature for another state accepted")
	}
}

// chanDecoders returns a constructor for each channel message, with its
// name.
func chanDecoders() []struct {
	name string
	msg  func() chanMessage
} {
	return []struct {
		name string
		msg  func() chanMessage
	}{
		{"ChanOpen", func() chanMessage { return &ChanOpen{} }},
		{"StateProposal", func() chanMessage { return &StateProposal{} }},
		{"StateSig", func() chanMessage { return &StateSig{} }},
		{"HtlcAdd", func() chanMessage { return &HtlcAdd{} }},
		{"HtlcFulfill", func() chanMessage { return &HtlcFulfill{} }},
		{"HtlcFail", func() chanMessage { return &HtlcFail{} }},
		{"RebindAnnounce", func() chanMessage { return &RebindAnnounce{} }},
		{"SpliceProposal", func() chanMessage { return &SpliceProposal{} }},
	}
}

// TestChanDecodeRejectsOversizedRecords is the G3 probe of
// design/audit/go.md for the channel messages: a stream whose one record
// claims 2^62 or 2^31 bytes, on every variable-length record of every
// channel message and on a record the decoder does not know, returns an
// error without allocating anything near the claim.
func TestChanDecodeRejectsOversizedRecords(t *testing.T) {
	const unknownType tlv.Type = 99
	varTypes := map[string][]tlv.Type{
		"StateProposal":  {TypeStateHtlcs},
		"StateSig":       {TypeSigNextNonce},
		"HtlcFail":       {TypeHtlcFailReason},
		"RebindAnnounce": {TypeRebindOutpoint, TypeRebindBoundTx},
	}

	const allocCeiling = 1 << 20
	for _, d := range chanDecoders() {
		types := append(varTypes[d.name], unknownType)
		for _, typ := range types {
			for _, length := range []uint64{1 << 62, 1 << 31} {
				stream := hostileStream(t, typ, length)
				err, allocated := decodeGuarded(func() error {
					return d.msg().Decode(
						bytes.NewReader(stream),
					)
				})
				switch {
				case err == nil:
					t.Errorf("%s.Decode accepted type %d "+
						"claiming 2^%d bytes", d.name, typ,
						bits.Len64(length)-1)

				case strings.HasPrefix(err.Error(), "panic"):
					t.Errorf("%s.Decode type %d length 2^%d: "+
						"%v", d.name, typ,
						bits.Len64(length)-1, err)
				}
				if allocated > allocCeiling {
					t.Errorf("%s.Decode type %d length 2^%d "+
						"allocated %d bytes", d.name, typ,
						bits.Len64(length)-1, allocated)
				}
			}
		}
	}

	// The HTLC cap admits the most HTLC outputs a standard settlement
	// can carry and refuses one more.
	full := &StateProposal{ChanID: [32]byte{1}, StateNum: 1,
		Htlcs: make([]Htlc, maxStateHtlcs)}
	for i := range full.Htlcs {
		full.Htlcs[i].ID = uint64(i + 1)
		full.Htlcs[i].CltvExpiry = 800_000
	}
	var buf bytes.Buffer
	if err := full.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if err := (&StateProposal{}).Decode(&buf); err != nil {
		t.Errorf("state with %d HTLCs rejected: %v", maxStateHtlcs, err)
	}
	full.Htlcs = append(full.Htlcs, Htlc{
		ID: uint64(maxStateHtlcs + 1), CltvExpiry: 800_000,
	})
	buf.Reset()
	if err := full.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if (&StateProposal{}).Decode(&buf) == nil {
		t.Errorf("state with %d HTLCs accepted", maxStateHtlcs+1)
	}
}

// splitStream parses a TLV stream into its records in order.
func splitStream(t *testing.T, b []byte) (types []uint64, vals [][]byte) {
	t.Helper()
	r := bytes.NewReader(b)
	var scratch [8]byte
	for r.Len() > 0 {
		typ, err := tlv.ReadVarInt(r, &scratch)
		if err != nil {
			t.Fatal(err)
		}
		l, err := tlv.ReadVarInt(r, &scratch)
		if err != nil {
			t.Fatal(err)
		}
		v := make([]byte, l)
		if _, err := io.ReadFull(r, v); err != nil {
			t.Fatal(err)
		}
		types, vals = append(types, typ), append(vals, v)
	}
	return types, vals
}

// TestChanDecodeRequiresMandatoryRecords is the G7c probe of
// design/audit/go.md: an empty stream decoded to a zero message, so an
// HtlcAdd with no amount, hash or expiry was well formed. Every channel
// decoder now rejects the empty stream, and a valid message with any one
// mandatory record removed, naming the record; removing an optional
// record (the HTLC failure reason, the bound transaction) still decodes.
func TestChanDecodeRequiresMandatoryRecords(t *testing.T) {
	open := testOpen()
	id := open.ChanID()
	op := wire.OutPoint{Hash: [32]byte{0xaa}, Index: 3}
	valid := map[string]chanMessage{
		"ChanOpen": open,
		"StateProposal": &StateProposal{ChanID: id, StateNum: 1,
			BalanceU: open.Capacity},
		"StateSig": &StateSig{
			ChanID: id, StateNum: 1, NextNonce: testPubNonce(),
		},
		"HtlcAdd": &HtlcAdd{ChanID: id, Htlc: Htlc{ID: 1, Amount: 1_000,
			CltvExpiry: 800_000}},
		"HtlcFulfill": &HtlcFulfill{ChanID: id, HtlcID: 1},
		"HtlcFail": &HtlcFail{ChanID: id, HtlcID: 1,
			Reason: []byte("no")},
		"RebindAnnounce": &RebindAnnounce{ChanID: id, Outpoint: op,
			StateNum: 1},
		"SpliceProposal": &SpliceProposal{ChanID: id, NewEpoch: 1},
	}
	optional := map[string]uint64{
		"HtlcFail":       uint64(TypeHtlcFailReason),
		"RebindAnnounce": uint64(TypeRebindBoundTx),
	}

	for _, d := range chanDecoders() {
		err := d.msg().Decode(bytes.NewReader(nil))
		if err == nil || !strings.Contains(err.Error(),
			"missing mandatory record 0") {

			t.Errorf("%s.Decode(empty): %v", d.name, err)
		}

		var buf bytes.Buffer
		if err := valid[d.name].Encode(&buf); err != nil {
			t.Fatalf("%s: encode: %v", d.name, err)
		}
		types, vals := splitStream(t, buf.Bytes())
		for skip := range types {
			var stream bytes.Buffer
			var scratch [8]byte
			for i := range types {
				if i == skip {
					continue
				}
				_ = tlv.WriteVarInt(&stream, types[i], &scratch)
				_ = tlv.WriteVarInt(
					&stream, uint64(len(vals[i])), &scratch,
				)
				stream.Write(vals[i])
			}
			err := d.msg().Decode(&stream)
			opt, hasOpt := optional[d.name]
			if hasOpt && types[skip] == opt {
				if err != nil {
					t.Errorf("%s without optional record "+
						"%d rejected: %v", d.name,
						types[skip], err)
				}
				continue
			}
			want := fmt.Sprintf("missing mandatory record %d",
				types[skip])
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s without record %d: %v", d.name,
					types[skip], err)
			}
		}
	}
}

// TestRebindAnnounceStateRange is the G7b probe of design/audit/go.md:
// ChanStateBase + StateNum wrapped in uint32, so state 2^32 - S + 5 with
// lock time 5 passed the update_n check. A state number outside
// 1..ChanMaxState (C.3.5) is now refused whether or not a bound
// transaction is attached.
func TestRebindAnnounceStateRange(t *testing.T) {
	op := wire.OutPoint{Hash: [32]byte{0xaa}, Index: 3}
	boundAt := func(lockTime uint32) []byte {
		tx := wire.NewMsgTx(script.ChanTxVersion)
		tx.AddTxIn(wire.NewTxIn(&op, nil, wire.TxWitness{make([]byte, 64)}))
		tx.LockTime = lockTime
		var buf bytes.Buffer
		if err := tx.Serialize(&buf); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	const wrapped = 1<<32 - script.ChanStateBase + 5
	cases := []struct {
		name  string
		state uint32
		tx    []byte
		ok    bool
	}{
		{"wrapped to lock time 5", wrapped, boundAt(5), false},
		{"wrapped, no tx", wrapped, nil, false},
		{"state 0", 0, boundAt(script.ChanStateBase), false},
		{"above MaxChanState", MaxChanState + 1, nil, false},
		{"MaxChanState", MaxChanState,
			boundAt(script.ChanStateBase + MaxChanState), true},
	}
	for _, tc := range cases {
		a := &RebindAnnounce{Outpoint: op, StateNum: tc.state,
			BoundTx: tc.tx}
		var buf bytes.Buffer
		if err := a.Encode(&buf); err != nil {
			t.Fatal(err)
		}
		err := (&RebindAnnounce{}).Decode(&buf)
		if tc.ok && err != nil {
			t.Errorf("%s rejected: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s accepted", tc.name)
		}
	}
}

// TestChanHtlcCltvHeightDomain verifies LT-VULN-02: timestamp-domain
// cltv_expiry (>= 500,000,000) is rejected by HtlcAdd.Decode,
// HtlcAdd.CheckDeadline, StateProposal.Decode and StateProposal.Validate.
func TestChanHtlcCltvHeightDomain(t *testing.T) {
	open := testOpen()
	id := open.ChanID()

	for _, badCltv := range []uint32{
		script.ChanStateBase, script.ChanStateBase + 1, math.MaxUint32,
	} {
		add := &HtlcAdd{ChanID: id, Htlc: Htlc{
			ID: 1, Amount: 10_000, CltvExpiry: badCltv,
		}}
		if err := add.CheckDeadline(800_000, 0, 221); err == nil {
			t.Fatalf("CheckDeadline accepted timestamp cltv_expiry %d", badCltv)
		}
		var buf bytes.Buffer
		if err := add.Encode(&buf); err != nil {
			t.Fatal(err)
		}
		if err := (&HtlcAdd{}).Decode(&buf); err == nil {
			t.Fatalf("HtlcAdd.Decode accepted timestamp cltv_expiry %d", badCltv)
		}

		st := &StateProposal{
			ChanID: id, StateNum: 1, BalanceU: 990_000,
			Htlcs: []Htlc{{ID: 1, Amount: 10_000, CltvExpiry: badCltv}},
		}
		if err := st.Validate(open, script.ModeC2); err == nil {
			t.Fatalf("StateProposal.Validate accepted timestamp cltv_expiry %d",
				badCltv)
		}
		buf.Reset()
		if err := st.Encode(&buf); err != nil {
			t.Fatal(err)
		}
		if err := (&StateProposal{}).Decode(&buf); err == nil {
			t.Fatalf("StateProposal.Decode accepted timestamp cltv_expiry %d",
				badCltv)
		}
	}

	// Boundary height 499_999_999 succeeds.
	goodAdd := &HtlcAdd{ChanID: id, Htlc: Htlc{
		ID: 1, Amount: 10_000, CltvExpiry: script.ChanStateBase - 1,
	}}
	if err := goodAdd.CheckDeadline(800_000, 0, 221); err != nil {
		t.Fatalf("CheckDeadline rejected height 499_999_999: %v", err)
	}
	var buf bytes.Buffer
	if err := goodAdd.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if err := (&HtlcAdd{}).Decode(&buf); err != nil {
		t.Fatalf("HtlcAdd.Decode rejected height 499_999_999: %v", err)
	}
}

// TestChanStateProgressionAndMTP verifies LT-VULN-20: StateNum is bounded at
// MaxChanState (1 << 30), sequential progression prevState + 1 is enforced by
// ValidateNext and NewSigningRound, and S + StateNum >= currentMTP is refused.
func TestChanStateProgressionAndMTP(t *testing.T) {
	open := testOpen()
	id := open.ChanID()
	const currentMTP uint32 = 1_700_000_000

	s1 := &StateProposal{ChanID: id, StateNum: 1, BalanceU: open.Capacity}
	if err := s1.ValidateNext(open, script.ModeC2, 0, currentMTP); err != nil {
		t.Fatalf("state 0 -> 1 rejected: %v", err)
	}
	if _, err := NewSigningRound(id, 0, 1, currentMTP, testJournal(t)); err != nil {
		t.Fatalf("NewSigningRound(0 -> 1) rejected: %v", err)
	}

	// Non-sequential jump 1 -> 5 rejected.
	s5 := &StateProposal{ChanID: id, StateNum: 5, BalanceU: open.Capacity}
	if err := s5.ValidateNext(open, script.ModeC2, 1, currentMTP); err == nil {
		t.Fatal("ValidateNext accepted state jump 1 -> 5")
	}
	if _, err := NewSigningRound(id, 1, 5, currentMTP, testJournal(t)); err == nil {
		t.Fatal("NewSigningRound accepted state jump 1 -> 5")
	}

	// Non-final S + StateNum >= currentMTP rejected.
	lowMTP := uint32(script.ChanStateBase + 1)
	if err := s1.ValidateNext(open, script.ModeC2, 0, lowMTP); err == nil {
		t.Fatal("ValidateNext accepted non-final locktime == currentMTP")
	}
	if _, err := NewSigningRound(id, 0, 1, lowMTP, testJournal(t)); err == nil {
		t.Fatal("NewSigningRound accepted non-final locktime == currentMTP")
	}
	ann := &RebindAnnounce{ChanID: id, StateNum: 1}
	if err := ann.CheckFinality(lowMTP); err == nil {
		t.Fatal("RebindAnnounce.CheckFinality accepted locktime == currentMTP")
	}
	if err := ann.CheckFinality(lowMTP + 1); err != nil {
		t.Fatalf("RebindAnnounce.CheckFinality rejected final locktime: %v", err)
	}
}

// TestChanDustAnchorDuplicateHtlcAndCollationVarint verifies LT-VULN-22:
// DustChan and Anchor bounds block P2A value sinks, duplicate HTLC IDs are
// rejected, and SettleCollationLen accounts for the 3-byte CompactSize varint
// at >= 252 HTLCs (253+ outputs).
func TestChanDustAnchorDuplicateHtlcAndCollationVarint(t *testing.T) {
	open := testOpen()
	id := open.ChanID()

	// DustChan bounds: > MaxDustChan and >= Capacity rejected.
	for _, dc := range []uint64{MaxDustChan + 1, open.Capacity, open.Capacity + 1} {
		bad := *open
		bad.DustChan = dc
		if bad.Validate() == nil {
			t.Fatalf("ChanOpen.Validate accepted DustChan = %d", dc)
		}
	}

	// 100%-capacity P2A (BalanceU=0, BalanceV=0 -> Anchor == Capacity) and
	// near-100%-capacity P2A (BalanceU=330, BalanceV=0 -> Anchor == 999,670)
	// must both be rejected.
	allP2A := &StateProposal{ChanID: id, StateNum: 1}
	if err := allP2A.Validate(open, script.ModeC2); err == nil {
		t.Fatal("StateProposal.Validate accepted 100% capacity in P2A anchor")
	}
	nearAllP2A := &StateProposal{ChanID: id, StateNum: 1, BalanceU: DustP2TR}
	if err := nearAllP2A.Validate(open, script.ModeC2); err == nil {
		t.Fatal("StateProposal.Validate accepted 999,670 sat in P2A anchor")
	}

	// Bounded trimmed anchor (e.g. 658 sat from 1 trimmed balance + 1 trimmed
	// HTLC, and up to MaxTrimmedOutputs * (DustChan - 1)) is accepted.
	maxTrim := uint64(MaxTrimmedOutputs) * (open.DustChan - 1)
	okTrim := &StateProposal{
		ChanID: id, StateNum: 1, BalanceU: open.Capacity - maxTrim,
	}
	if err := okTrim.Validate(open, script.ModeC2); err != nil {
		t.Fatalf("StateProposal.Validate rejected bounded %d-sat anchor: %v",
			maxTrim, err)
	}
	overTrim := &StateProposal{
		ChanID: id, StateNum: 1, BalanceU: open.Capacity - maxTrim - 1,
	}
	if err := overTrim.Validate(open, script.ModeC2); err == nil {
		t.Fatal("StateProposal.Validate accepted anchor above MaxTrimmedOutputs bound")
	}

	// Duplicate HTLC IDs rejected by Validate and Decode.
	dup := &StateProposal{
		ChanID: id, StateNum: 1, BalanceU: open.Capacity - 2_000,
		Htlcs: []Htlc{
			{ID: 7, Amount: 1_000, CltvExpiry: 800_300},
			{ID: 7, Amount: 1_000, CltvExpiry: 800_400},
		},
	}
	if err := dup.Validate(open, script.ModeC2); err == nil {
		t.Fatal("StateProposal.Validate accepted duplicate HTLC ID")
	}
	var buf bytes.Buffer
	if err := dup.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if err := (&StateProposal{}).Decode(&buf); err == nil {
		t.Fatal("StateProposal.Decode accepted duplicate HTLC ID")
	}

	// SettleCollationLen exact byte match against script.ChanCollate across
	// the 252/253 CompactSize varint boundary.
	prevOut := wire.NewTxOut(int64(open.Capacity), tree.P2TR(open.PChan))
	for _, nHtlcs := range []int{0, 8, 250, 251, 252, 300} {
		sp := &StateProposal{
			ChanID:   id,
			StateNum: 1,
			BalanceU: open.Capacity - uint64(nHtlcs)*1_000 - 1_000,
			BalanceV: 1_000,
			Htlcs:    make([]Htlc, nHtlcs),
		}
		tx := wire.NewMsgTx(script.ChanTxVersion)
		tx.AddTxIn(&wire.TxIn{Sequence: open.CsvDelay})
		tx.AddTxOut(wire.NewTxOut(int64(sp.BalanceU), tree.P2TR(open.OwnerKey)))
		tx.AddTxOut(wire.NewTxOut(int64(sp.BalanceV), tree.P2TR(open.PChan)))
		for i := range nHtlcs {
			sp.Htlcs[i] = Htlc{
				ID: uint64(i + 1), Amount: 1_000, CltvExpiry: 800_300,
			}
			tx.AddTxOut(wire.NewTxOut(1_000, tree.P2TR(open.OwnerKey)))
		}
		tx.AddTxOut(wire.NewTxOut(0, script.P2ASpk))

		blob, err := script.ChanCollate(script.SelChanSet, tx, 0, prevOut)
		if err != nil {
			t.Fatalf("ChanCollate(%d): %v", nHtlcs, err)
		}
		if got, want := sp.SettleCollationLen(), len(blob); got != want {
			t.Fatalf("nHtlcs=%d: SettleCollationLen() = %d, ChanCollate = %d",
				nHtlcs, got, want)
		}
	}
}

// TestChanEpochKeysNonceReuseAndRebindEOF verifies LT-VULN-14(c,d) and
// LT-VULN-23: ChanOpen key/capacity/epoch checks, SpliceProposal uint32
// wraparound guard, StateProposal ChanID binding, SigningRound duplicate-send
// MuSig2 nonce-reuse prevention, StateSig curve/scalar validation, and
// RebindAnnounce trailing-byte/version/witness checks.
func TestChanEpochKeysNonceReuseAndRebindEOF(t *testing.T) {
	open := testOpen()
	id := open.ChanID()

	// ChanOpen: Epoch != 0, Capacity >= MaxAmount, invalid keys, OwnerKey == PChan.
	badEpoch := *open
	badEpoch.Epoch = 1
	if badEpoch.Validate() == nil {
		t.Fatal("ChanOpen.Validate accepted non-zero opening Epoch")
	}
	badCap := *open
	badCap.Capacity = tree.MaxAmount
	badCap.BalanceU = tree.MaxAmount - badCap.BalanceV
	if badCap.Validate() == nil {
		t.Fatal("ChanOpen.Validate accepted Capacity >= tree.MaxAmount")
	}
	badOwner := *open
	badOwner.OwnerKey = [32]byte{}
	if badOwner.Validate() == nil {
		t.Fatal("ChanOpen.Validate accepted zero OwnerKey")
	}
	badPChan := *open
	badPChan.PChan = [32]byte{}
	if badPChan.Validate() == nil {
		t.Fatal("ChanOpen.Validate accepted zero PChan")
	}
	sameKeys := *open
	sameKeys.OwnerKey = sameKeys.PChan
	if sameKeys.Validate() == nil {
		t.Fatal("ChanOpen.Validate accepted OwnerKey == PChan (C.1.1 rule 3)")
	}

	// SpliceProposal: uint32 wraparound MaxUint32 -> 0 rejected.
	maxEp := *open
	maxEp.Epoch = math.MaxUint32
	wrapSplice := &SpliceProposal{
		ChanID: maxEp.ChanID(), NewCapacity: open.Capacity,
		NewEpoch: 0, BalanceU: open.BalanceU, BalanceV: open.BalanceV,
	}
	if _, err := wrapSplice.Apply(&maxEp); err == nil {
		t.Fatal("SpliceProposal.Apply accepted MaxUint32 -> 0 epoch wraparound")
	}

	// StateProposal.Validate: wrong ChanID rejected.
	wrongChan := &StateProposal{
		ChanID: [32]byte{0xff}, StateNum: 1, BalanceU: open.Capacity,
	}
	if err := wrongChan.Validate(open, script.ModeC2); err == nil {
		t.Fatal("StateProposal.Validate accepted wrong ChanID")
	}

	// SigningRound.Send / Receive: duplicate partial-sig send or receive for
	// the same role must fail with ErrSigningOrder (preventing MuSig2 nonce reuse).
	round := &SigningRound{
		ChanID: id, StateNum: 2, Journal: testJournal(t),
	}
	settleSig := &StateSig{ChanID: id, StateNum: 2, Role: RoleSettle}
	updateSig := &StateSig{ChanID: id, StateNum: 2, Role: RoleUpdate}
	if err := round.Send(settleSig, testUse(RoleSettle)); err != nil {
		t.Fatalf("first Send(RoleSettle): %v", err)
	}
	if err := round.Send(settleSig, testUse(RoleSettle)); !errors.Is(err, ErrSigningOrder) {
		t.Fatalf("duplicate Send(RoleSettle) = %v, want ErrSigningOrder", err)
	}
	if err := round.Receive(settleSig); err != nil {
		t.Fatalf("first Receive(RoleSettle): %v", err)
	}
	if err := round.Receive(settleSig); !errors.Is(err, ErrSigningOrder) {
		t.Fatalf("duplicate Receive(RoleSettle) = %v, want ErrSigningOrder", err)
	}
	if err := round.Send(updateSig, testUse(RoleUpdate)); err != nil {
		t.Fatalf("first Send(RoleUpdate): %v", err)
	}
	if err := round.Send(updateSig, testUse(RoleUpdate)); !errors.Is(err, ErrSigningOrder) {
		t.Fatalf("duplicate Send(RoleUpdate) = %v, want ErrSigningOrder", err)
	}

	// StateSig.Decode: zero/off-curve NextNonce and PartialSig >= N rejected.
	zeroNonceSig := &StateSig{ChanID: id, StateNum: 1}
	var buf bytes.Buffer
	if err := zeroNonceSig.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if err := (&StateSig{}).Decode(&buf); err == nil {
		t.Fatal("StateSig.Decode accepted all-zero NextNonce")
	}

	overNSig := &StateSig{
		ChanID: id, StateNum: 1, NextNonce: testPubNonce(),
	}
	for i := range overNSig.PartialSig {
		overNSig.PartialSig[i] = 0xff
	}
	buf.Reset()
	if err := overNSig.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if err := (&StateSig{}).Decode(&buf); err == nil {
		t.Fatal("StateSig.Decode accepted PartialSig >= N")
	}

	// RebindAnnounce.Decode: trailing garbage, wrong version (v1/v2), and
	// witnessless tx rejected.
	op := wire.OutPoint{Hash: [32]byte{0xbb}, Index: 1}
	mkBound := func(ver int32, wit wire.TxWitness, trailing []byte) []byte {
		tx := wire.NewMsgTx(ver)
		tx.AddTxIn(wire.NewTxIn(&op, nil, wit))
		tx.LockTime = script.ChanStateBase + 3
		var b bytes.Buffer
		if err := tx.Serialize(&b); err != nil {
			t.Fatal(err)
		}
		b.Write(trailing)
		return b.Bytes()
	}
	for name, raw := range map[string][]byte{
		"trailing bytes": mkBound(script.ChanTxVersion, wire.TxWitness{{0x01}}, []byte{0x00}),
		"v1 tx":          mkBound(1, wire.TxWitness{{0x01}}, nil),
		"v2 tx":          mkBound(2, wire.TxWitness{{0x01}}, nil),
		"empty witness":  mkBound(script.ChanTxVersion, nil, nil),
	} {
		ann := &RebindAnnounce{ChanID: id, Outpoint: op, StateNum: 3, BoundTx: raw}
		buf.Reset()
		if err := ann.Encode(&buf); err != nil {
			t.Fatal(err)
		}
		if err := (&RebindAnnounce{}).Decode(&buf); err == nil {
			t.Fatalf("RebindAnnounce.Decode accepted %s", name)
		}
	}
}
