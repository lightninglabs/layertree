package txn

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"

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
	ErrFloorSigned = errors.New("txn: a merge voucher names this leaf's " +
		"body: advance its seq instead (spec 9.5)")

	// ErrRaiseSigned is returned for a merge voucher over a body whose
	// amount a co-signed write has raised. That write may still confirm,
	// and the voucher would pay out the increase.
	ErrRaiseSigned = errors.New("txn: a co-signed write has raised this " +
		"body: advance its seq before signing a voucher (spec 9.5)")

	// ErrCarveSigned is returned for a merge voucher over a leaf whose
	// owner key and nonce a signed carve voucher also gives its claim
	// leaf. That voucher may still be redeemed, and the merge voucher
	// would draw on the claim leaf too.
	ErrCarveSigned = errors.New("txn: a carve voucher creates a leaf " +
		"with this owner key and nonce: change the nonce before " +
		"signing a merge voucher (spec 9.5)")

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

// FloorRecord is what the operator has signed under one body, or under one
// owner key and nonce. A body's record uses Floor and Raised, and the other
// uses Floor and Carved.
type FloorRecord struct {
	// Floor is set once a merge voucher has been signed.
	Floor bool

	// Carved is set once a carve voucher whose claim leaf has the owner
	// key and nonce has been signed.
	Carved bool

	// Raised is set once a write that raises the body's amount where it
	// stands has been approved for signing.
	Raised bool
}

// FloorStore keeps the records. When Put returns nil the record must survive
// a crash. Records are never removed, including on a reorganisation.
type FloorStore interface {
	Load() (map[FloorKey]FloorRecord, error)
	Put(key FloorKey, record FloorRecord) error
}

// FloorLedger keeps merge vouchers apart from raises of the same body at one
// position, and from carve vouchers that create a leaf with the same owner
// key and nonce. There can be one or the other and never both, whichever was
// signed first and whether or not it has confirmed, so the ledger does not
// watch the chain. It does not keep the quiet period of spec 9.5. One ledger
// must serve everything that signs for the operator, its carve vouchers
// included.
type FloorLedger struct {
	mu      sync.Mutex
	store   FloorStore
	records map[FloorKey]FloorRecord
}

// NewFloorLedger returns the ledger held in store.
func NewFloorLedger(store FloorStore) (*FloorLedger, error) {
	if store == nil {
		return nil, errors.New("txn: a floor ledger needs a store")
	}
	records, err := store.Load()
	if err != nil {
		return nil, err
	}
	own := make(map[FloorKey]FloorRecord, len(records))
	for key, record := range records {
		own[key] = record
	}
	return &FloorLedger{store: store, records: own}, nil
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

// SignMergeVoucher is the source owner's merge voucher for CLAIM^m (spec
// 7.5.4), or for CLAIM^hm with a payment hash: a BIP-340 signature over
// H_voucher_m(tree_id || body(source) || le64(floor)). floor is the absolute
// amount the source is lowered to, so once the source holds floor or less
// the voucher moves nothing. The ledger records the voucher durably before
// it is signed.
func (l *FloorLedger) SignMergeVoucher(ownerKey *btcec.PrivateKey,
	treeID [32]byte, source *tree.Leaf, floor uint64,
	paymentHash *[32]byte) ([]byte, error) {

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
	idKey := leafKey(treeID, source)
	id := l.records[idKey]
	if id.Carved {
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
// consult this ledger, so the claim leaf's owner key and nonce are checked
// and recorded durably before it is signed. The same claim leaf may be
// signed for again, as spec 9.6 requires when its source changes.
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
	record.Carved = true
	if err := l.put(key, record); err != nil {
		return nil, err
	}
	if paymentHash != nil {
		return SignVoucherH(ownerKey, treeID, source, claim, *paymentHash)
	}
	return SignVoucher(ownerKey, treeID, source, claim)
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
// next, and records durably every body the step raises. A leaf whose body a
// voucher names may only stay where it is, at its amount or less. To replace
// vouchers, build the write to the new body first, then sign its vouchers,
// and have the exit key's holder sign the write last. Once the new body has
// a voucher, the write cannot be rebuilt.
func (l *FloorLedger) approve(treeID [32]byte, cur, next *tree.Tree) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Check every leaf before recording any, so a refused write leaves no
	// record behind.
	raised := make(map[FloorKey]FloorRecord)
	had, has := count(treeID, cur), count(treeID, next)
	for pos, leaf := range next.Leaves {
		old := cur.Leaves[pos]
		key := floorKey(treeID, leaf)
		stays := old != nil && floorKey(treeID, old) == key
		if stays && leaf.Amount <= old.Amount {
			continue
		}
		record := l.records[key]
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
			raised[key] = record
		}
	}
	for key, record := range raised {
		if err := l.put(key, record); err != nil {
			return err
		}
	}
	return nil
}

// approveWrite applies the operator's ledger, if the state carries one, to a
// transition the operator co-signs. Only a merge-capable tree needs it.
func (st *TreeState) approveWrite(r rules, next *tree.Tree) error {
	if st.Ledger == nil || !r.merge {
		return nil
	}
	return st.Ledger.approve(r.treeID, st.Tree, next)
}

// approveClaim refuses a carve to next whose claim leaf has a body, or an
// owner key and nonce, that has a merge voucher, since the voucher could draw
// on the new leaf. It also refuses a claim leaf that shares its owner key and
// nonce with another leaf of next. An operator signs a carve as the owner of
// its source, so approveWrite does not see it.
func (st *TreeState) approveClaim(r rules, next *tree.Tree,
	claim *tree.Leaf) error {

	if st.Ledger == nil || !r.merge {
		return nil
	}
	l := st.Ledger
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.records[floorKey(r.treeID, claim)].Floor {
		return fmt.Errorf("txn: claim leaf: %w", ErrFloorSigned)
	}
	id := leafKey(r.treeID, claim)
	if count(r.treeID, next)[id] > 1 || l.records[id].Floor {
		return fmt.Errorf("txn: claim leaf: %w", ErrLeafReused)
	}
	return nil
}
