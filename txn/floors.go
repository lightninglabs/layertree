package txn

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire"

	"github.com/roasbeef/layertree/tree"
)

// A merge voucher lowers its source to a level Y and pays out everything
// above it (spec 7.5.4). It can be redeemed by anyone for as long as a leaf
// with the source's body holds more than Y, so whatever raises that leaf is
// paid out too. With the operator's money, only a write it co-signs or a
// carve of its own leaf can do that, so the operator keeps this record
// (spec 9.5).

var (
	// ErrFloorSigned is returned for a co-signed write that would raise,
	// move or bring back a leaf whose body a merge voucher names, and for
	// a carve whose claim leaf has such a body.
	ErrFloorSigned = errors.New("txn: a merge voucher names this body, " +
		"so use another (spec 9.5)")

	// ErrRaiseSigned is returned for a merge voucher over a body whose
	// amount a co-signed write has raised. That write may still confirm,
	// and the voucher would pay out the increase.
	ErrRaiseSigned = errors.New("txn: a co-signed write has raised this " +
		"body: advance its seq before signing a voucher (spec 9.5)")

	// ErrCarveSigned is returned for a merge voucher over a leaf that a
	// carve could also produce: a signed carve voucher gives its claim
	// leaf the same owner key and nonce, or an approved carve or signed
	// carve voucher leaves its source with this body. That carve may
	// still confirm, at an amount the voucher's level was not meant for.
	ErrCarveSigned = errors.New("txn: a carve can produce this body: " +
		"use another, with a new nonce if a carve voucher creates " +
		"the leaf (spec 9.5)")

	// ErrAmbiguous is returned for a replacement voucher over a body that
	// may hold more than one amount. Two versions of a write or a carve
	// that creates it have been built, or a write that lowers it where it
	// stands. The voucher's level is right for only one of them, and any
	// may confirm.
	ErrAmbiguous = errors.New("txn: more than one transaction sets this " +
		"body's amount, so use another (spec 9.5)")

	// ErrLeafReused is returned for a new leaf whose owner key and nonce
	// another leaf of the same tree has, or a leaf with merge vouchers
	// has had.
	ErrLeafReused = errors.New("txn: a new leaf needs an owner key and " +
		"nonce of its own (spec 5.2, 9.5)")
)

// FloorKey identifies a record in one lineage: a leaf's body, which a merge
// voucher is bound to, or a leaf's owner key and nonce.
type FloorKey [32]byte

func floorKey(treeID [32]byte, leaf *tree.Leaf) FloorKey {
	h := sha256.New()
	h.Write(treeID[:])
	h.Write(leaf.Body())

	var key FloorKey
	copy(key[:], h.Sum(nil))
	return key
}

// leafKey identifies a leaf through every change that keeps its owner key
// and nonce. The tag and the length keep it apart from a body's key.
func leafKey(treeID [32]byte, leaf *tree.Leaf) FloorKey {
	h := sha256.New()
	h.Write([]byte("leaf"))
	h.Write(treeID[:])
	h.Write(leaf.OwnerKey[:])
	h.Write(tree.Le32(leaf.Nonce))

	var key FloorKey
	copy(key[:], h.Sum(nil))
	return key
}

// residualKey is the body key of what a carve leaves of source. Only its seq
// changes, whatever is carved.
func residualKey(treeID [32]byte, source *tree.Leaf) FloorKey {
	left := *source
	left.Seq++
	return floorKey(treeID, &left)
}

// FloorRecord is what the operator has signed or built under one body, or
// signed under one owner key and nonce. Raised, Version and Ambiguous
// are used only for a body.
type FloorRecord struct {
	// Floor is set once a merge voucher has been signed.
	Floor bool

	// Carved is set for a body once a carve that leaves its source with
	// that body has been approved, or a voucher for one signed. It is set
	// for an owner key and nonce once a carve voucher whose claim leaf
	// has them has been signed.
	Carved bool

	// Raised is set once a write that raises the body's amount where it
	// stands has been approved for signing.
	Raised bool

	// Version is the first version built of a write or a carve that
	// creates the body or moves it. It is zero if there is none.
	Version [32]byte

	// Ambiguous is set once a second version has been built, or a write
	// that lowers the body's amount where it stands.
	Ambiguous bool
}

// created records a version that creates the body or moves it.
func (f *FloorRecord) created(version [32]byte) {
	if f.Version == [32]byte{} {
		f.Version = version
	}
	if f.Version != version {
		f.Ambiguous = true
	}
}

// stepVersion identifies a version of a step: the tree output it spends and
// the whole state it leaves. One source's amounts are not enough. The
// same amount over a different output can follow a merge, and the same
// output with a different state can keep the old source as well. Fees and
// other inputs are left out, so they can change without a new version.
func stepVersion(op wire.OutPoint, next *tree.Tree) [32]byte {
	root := next.Root()
	h := sha256.New()
	h.Write(op.Hash[:])
	h.Write(tree.Le32(op.Index))
	h.Write(root.Hash[:])

	var version [32]byte
	copy(version[:], h.Sum(nil))
	return version
}

// FloorStore keeps the records. When Put returns nil the record must survive
// a crash. Records are never removed, including on a reorganisation.
type FloorStore interface {
	Load() (map[FloorKey]FloorRecord, error)
	Put(key FloorKey, record FloorRecord) error
}

// FloorLedger keeps merge vouchers apart from raises of the same body at one
// position, from carve vouchers that create a leaf with the same owner key
// and nonce, and from carves that leave their source with the same body.
// There can be one or the other and never both, whichever was
// signed first and whether or not it has confirmed, so the ledger does not
// watch the chain. Its QuietPeriod does that for new payments. One ledger
// must serve everything that signs for the operator, its carve vouchers
// included.
type FloorLedger struct {
	mu      sync.Mutex
	store   FloorStore
	records map[FloorKey]FloorRecord

	// quiet is locked before mu wherever both are.
	quiet *QuietPeriod
}

// NewFloorLedger returns the ledger held in store. quiet is the operator's
// quiet period. The builders record writes in it, and SignPaymentVoucher
// checks it.
func NewFloorLedger(store FloorStore, quiet *QuietPeriod) (*FloorLedger,
	error) {

	if store == nil || quiet == nil {
		return nil, errors.New("txn: a floor ledger needs a store and " +
			"a quiet period")
	}
	records, err := store.Load()
	if err != nil {
		return nil, err
	}
	own := make(map[FloorKey]FloorRecord, len(records))
	for key, record := range records {
		own[key] = record
	}
	return &FloorLedger{store: store, records: own, quiet: quiet}, nil
}

func (l *FloorLedger) put(key FloorKey, record FloorRecord) error {
	if old, ok := l.records[key]; ok && old == record {
		return nil
	}
	if err := l.store.Put(key, record); err != nil {
		return fmt.Errorf("txn: floor ledger: %w", err)
	}
	l.records[key] = record
	return nil
}

// SignPaymentVoucher signs a merge voucher for a new payment, as
// SignReplacementVoucher does, but only if src is in the latest final state
// and no write of it is pending. Otherwise it returns ErrNotFinal or
// ErrQuiet (spec 9.5). Every voucher that covers a payment not yet released
// must be signed with it.
func (l *FloorLedger) SignPaymentVoucher(ownerKey *btcec.PrivateKey,
	src Source, floor uint64, paymentHash *[32]byte) ([]byte, error) {

	var sig []byte
	err := l.quiet.pay(src, func() error {
		var err error
		sig, err = l.signVoucher(
			ownerKey, src.TreeID, src.Leaf, floor, paymentHash,
			false,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// SignReplacementVoucher signs a merge voucher that covers only payments
// already released: one that replaces vouchers a write voids, or one the
// operator redeems itself to settle. It can be signed in a quiet period, so
// it must never cover a new payment. The quiet period does not check this.
// To replace the vouchers a write voids, build the write that creates the
// new body first, compute floor from it, and sign the write last. Never
// compute floor from a write that lowers the source under the same body,
// since the voucher could be redeemed at the old amount. Such a write has to
// change the body instead. SignReplacementVoucher returns ErrAmbiguous for a
// body that a write has lowered, or that has been built in more than one
// version. It cannot tell if floor was computed from a decrease that has not
// been built. SignPaymentVoucher does not need this check, as no other
// version can confirm once the quiet period is over, if writes are signed
// only over a final state (spec 9.5).
//
// It is the source owner's merge voucher for CLAIM^m (spec
// 7.5.4), or for CLAIM^hm with a payment hash: a BIP-340 signature over
// H_voucher_m(tree_id || body(source) || le64(floor)). floor is the absolute
// amount the source is lowered to, so once the source holds floor or less
// the voucher moves nothing. The ledger records the voucher durably before
// it is signed.
func (l *FloorLedger) SignReplacementVoucher(ownerKey *btcec.PrivateKey,
	treeID [32]byte, source *tree.Leaf, floor uint64,
	paymentHash *[32]byte) ([]byte, error) {

	return l.signVoucher(
		ownerKey, treeID, source, floor, paymentHash, true,
	)
}

// signVoucher records and signs a merge voucher. replacement is set unless
// the quiet period has been checked.
func (l *FloorLedger) signVoucher(ownerKey *btcec.PrivateKey,
	treeID [32]byte, source *tree.Leaf, floor uint64,
	paymentHash *[32]byte, replacement bool) ([]byte, error) {

	if floor >= source.Amount {
		return nil, fmt.Errorf("txn: the level %d is not below the "+
			"source's %d", floor, source.Amount)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	key := floorKey(treeID, source)
	record := l.records[key]
	if record.Raised {
		return nil, ErrRaiseSigned
	}
	if replacement && record.Ambiguous {
		return nil, ErrAmbiguous
	}
	idKey := leafKey(treeID, source)
	id := l.records[idKey]
	if record.Carved || id.Carved {
		return nil, ErrCarveSigned
	}
	id.Floor = true
	if err := l.put(idKey, id); err != nil {
		return nil, err
	}
	record.Floor = true
	if err := l.put(key, record); err != nil {
		return nil, err
	}
	msg := tree.VoucherMMsg(treeID, source, floor, paymentHash)
	return SignSchnorr(ownerKey, msg[:])
}

// SignCarveVoucher is SignVoucher, or SignVoucherH with a payment hash, for
// an owner that also signs merge vouchers. A carve voucher can be redeemed
// against any later state that holds its source, and the redeemer does not
// consult this ledger. So the claim leaf's owner key and nonce, and the body
// the carve leaves its source with, are checked and recorded durably before
// it is signed. The same claim leaf may be signed for again, as spec 9.6
// requires when its source changes.
func (l *FloorLedger) SignCarveVoucher(ownerKey *btcec.PrivateKey,
	treeID [32]byte, source, claim *tree.Leaf,
	paymentHash *[32]byte) ([]byte, error) {

	l.mu.Lock()
	defer l.mu.Unlock()

	key := leafKey(treeID, claim)
	record := l.records[key]
	if record.Floor {
		return nil, fmt.Errorf("claim leaf: %w", ErrLeafReused)
	}
	if err := l.approveResidual(treeID, source); err != nil {
		return nil, err
	}
	record.Carved = true
	if err := l.put(key, record); err != nil {
		return nil, err
	}
	if paymentHash != nil {
		return SignVoucherH(ownerKey, treeID, source, claim, *paymentHash)
	}
	return SignVoucher(ownerKey, treeID, source, claim)
}

// approveResidual refuses a carve that would leave source with a body a
// merge voucher names, and records the body durably otherwise. l.mu is held.
func (l *FloorLedger) approveResidual(treeID [32]byte,
	source *tree.Leaf) error {

	key := residualKey(treeID, source)
	record := l.records[key]
	if record.Floor {
		return fmt.Errorf("what is left of the source: %w",
			ErrFloorSigned)
	}
	record.Carved = true
	return l.put(key, record)
}

// count returns how many leaves of t have each owner key and nonce.
func count(treeID [32]byte, t *tree.Tree) map[FloorKey]int {
	n := make(map[FloorKey]int, len(t.Leaves))
	for _, leaf := range t.Leaves {
		n[leafKey(treeID, leaf)]++
	}
	return n
}

// approve reports whether the operator may co-sign the step from cur to
// next. It durably records every body the step raises or lowers where it
// stands, and the version of every body it creates or moves. A leaf whose body a
// voucher names may only stay where it is, at its amount or less. To replace
// vouchers, build the write to the new body first, then sign its vouchers,
// then sign the write, and have the exit key's holder sign it last. Once the
// new body has a voucher, the write cannot be rebuilt. If it was rebuilt
// before that, the new body cannot have a replacement voucher. Nor can a
// body that is lowered, except by a 7.9 rule 8 transfer, which pays the
// recipient.
func (l *FloorLedger) approve(r rules, op wire.OutPoint,
	cur, next *tree.Tree) error {

	l.mu.Lock()
	defer l.mu.Unlock()

	// Check every leaf before recording any, so a refused write leaves no
	// record behind.
	changed := make(map[FloorKey]FloorRecord)
	version := stepVersion(op, next)
	treeID := r.treeID
	had, has := count(treeID, cur), count(treeID, next)
	for pos, leaf := range next.Leaves {
		old := cur.Leaves[pos]
		key := floorKey(treeID, leaf)
		stays := old != nil && floorKey(treeID, old) == key
		if stays && leaf.Amount == old.Amount {
			continue
		}

		// Another leaf of this step may have the same body.
		record, ok := changed[key]
		if !ok {
			record = l.records[key]
		}
		if stays && leaf.Amount < old.Amount {
			if !r.transferred(cur, next, pos&^1) {
				record.Ambiguous = true
				changed[key] = record
			}
			continue
		}
		if record.Floor {
			return fmt.Errorf("position %d: %w", pos, ErrFloorSigned)
		}

		// The same holds for a new leaf that shares only its owner key
		// and nonce with one that has vouchers. A carve raises seq, so
		// it could take the new leaf to the body they name. Two such
		// leaves at once are refused whatever has been signed.
		id := leafKey(treeID, leaf)
		if has[id] > had[id] && (has[id] > 1 || l.records[id].Floor) {
			return fmt.Errorf("position %d: %w", pos, ErrLeafReused)
		}
		if stays {
			record.Raised = true
		} else {
			record.created(version)
		}
		changed[key] = record
	}
	for key, record := range changed {
		if err := l.put(key, record); err != nil {
			return err
		}
	}
	return nil
}

// approveWrite applies the operator's ledger, if the state carries one, to a
// transition the operator co-signs, and starts the quiet period of every
// leaf it changes. The operator signs after this returns, so the quiet
// period starts here, even if the write is never signed. Only a
// merge-capable tree needs it.
func (st *TreeState) approveWrite(r rules, next *tree.Tree) error {
	if st.Ledger == nil || !r.merge {
		return nil
	}
	q := st.Ledger.quiet
	q.mu.Lock()
	defer q.mu.Unlock()

	// A refused write must not start a quiet period, so the ledger goes
	// first. If the record then fails, the write is refused and what is
	// left in the ledger can only refuse more.
	err := st.Ledger.approve(r, st.OutPoint, st.Tree, next)
	if err != nil {
		return err
	}
	return q.record(r.treeID, st.OutPoint, r.changedLeaves(st.Tree, next))
}

// approveCarve refuses a carve whose claim leaf has a body, or an owner key
// and nonce, that has a merge voucher, since the voucher could draw on the
// new leaf. It also refuses a claim leaf that shares its owner key and nonce
// with any leaf of the current state. That includes the source, even when it
// is drained, since the claim leaf could stand in for it at another amount.
// It records the claim leaf's body as created by this version, and what is
// left of the source goes through approveResidual. An operator signs
// a carve as the owner of its source, so approveWrite does not see it. The
// checks do not depend on who owns the source, so set the ledger only to
// build the operator's own carves. A member may keep its pair in a drain.
func (st *TreeState) approveCarve(r rules, source, claim *tree.Leaf,
	next *tree.Tree) error {

	if st.Ledger == nil || !r.merge {
		return nil
	}
	l := st.Ledger
	l.mu.Lock()
	defer l.mu.Unlock()

	key := floorKey(r.treeID, claim)
	record := l.records[key]
	if record.Floor {
		return fmt.Errorf("txn: claim leaf: %w", ErrFloorSigned)
	}
	id := leafKey(r.treeID, claim)
	if count(r.treeID, st.Tree)[id] > 0 || l.records[id].Floor {
		return fmt.Errorf("txn: claim leaf: %w", ErrLeafReused)
	}
	if source.Amount != claim.Amount {
		if err := l.approveResidual(r.treeID, source); err != nil {
			return err
		}
	}
	record.created(stepVersion(st.OutPoint, next))
	return l.put(key, record)
}
