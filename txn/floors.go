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
)

// FloorKey identifies a leaf's body in one lineage, the pair a merge voucher
// is bound to.
type FloorKey [32]byte

func floorKey(treeID [32]byte, leaf *tree.Leaf) FloorKey {
	h := sha256.New()
	h.Write(treeID[:])
	h.Write(leaf.Body())

	var key FloorKey
	copy(key[:], h.Sum(nil))
	return key
}

// FloorRecord is what the operator has signed under one body.
type FloorRecord struct {
	// Floor is set once a merge voucher has been signed.
	Floor bool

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

// FloorLedger keeps merge vouchers and raises of the same body at one
// position apart. A body can have one or the other and never both, whichever
// was signed first and whether or not it has confirmed, so the ledger does
// not watch the chain. It does not keep the quiet period of spec 9.5. One
// ledger must serve everything that signs for the operator.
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
	record.Floor = true
	if err := l.put(key, record); err != nil {
		return nil, err
	}
	msg := tree.VoucherMMsg(treeID, source, floor, paymentHash)
	return SignSchnorr(ownerKey, msg[:])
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

// approveClaim refuses a carve whose claim leaf has a body a merge voucher
// names, since the voucher would draw on the new leaf. An operator signs a
// carve as the owner of its source, so approveWrite does not see it.
func (st *TreeState) approveClaim(r rules, claim *tree.Leaf) error {
	if st.Ledger == nil || !r.merge {
		return nil
	}
	l := st.Ledger
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.records[floorKey(r.treeID, claim)].Floor {
		return fmt.Errorf("txn: claim leaf: %w", ErrFloorSigned)
	}
	return nil
}
