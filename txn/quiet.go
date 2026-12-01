package txn

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/btcsuite/btcd/wire"

	"github.com/roasbeef/layertree/tree"
)

// A merge voucher is right for one amount of one body, and a write of its
// source may confirm late, lose to another or be reorganised away. Neither
// party makes a new payment from the source until the outcome is final
// (spec 9.5, quiet period). Each party keeps a QuietPeriod of its own.

var (
	// ErrQuiet is returned for a new payment while a write of its source
	// could still confirm or be undone.
	ErrQuiet = errors.New("txn: a write of this source is not final, so " +
		"no new payment can be made from it (spec 9.5)")

	// ErrNotFinal is returned for a new payment from a source that is not
	// in the party's latest final state.
	ErrNotFinal = errors.New("txn: the source is not in the latest " +
		"final state (spec 9.5)")
)

// Finality is a party's view of the chain. The party decides how deep a
// transaction has to be to be final, and must never see a final transaction
// become anything else. An error refuses whatever was being checked.
type Finality interface {
	// Current reports whether op is the tree output of a latest final
	// state: the transaction that created it is final, and no final
	// transaction spends it.
	Current(op wire.OutPoint) (bool, error)

	// Settled reports whether nothing that spends op can confirm or be
	// undone any more. Either a final transaction spends op, or one
	// conflicts with the transaction that created op or an ancestor of
	// it. Failing to find op is not enough, since it could come back. To
	// tell that a branch that never confirmed is dead, keep the
	// transactions that led to op. Until Settled can tell, payments from
	// the leaf are refused.
	Settled(op wire.OutPoint) (bool, error)
}

// WriteStore keeps the tree outputs that signed writes of a leaf may spend,
// by the leaf's owner key and nonce. When Put returns nil, outs has replaced
// what was stored for key and must survive a crash. An operator's store has
// an entry for every leaf its builders record, and one Put is made for each.
// Settled outputs are dropped only when the same key is recorded again, so
// the store grows with the number of leaves.
type WriteStore interface {
	Load() (map[FloorKey][]wire.OutPoint, error)
	Put(key FloorKey, outs []wire.OutPoint) error
}

// Source is the source of a merge voucher as it stands in one state. The
// caller must have checked a path from Leaf to the tree output at OutPoint,
// and that the tree's scripts carry TreeID.
type Source struct {
	TreeID   [32]byte
	Leaf     *tree.Leaf
	OutPoint wire.OutPoint
}

// QuietPeriod refuses new payments from a source while a write of it is not
// final. One QuietPeriod must serve everything that signs writes or makes
// payments for the party. It holds one lock while a write is recorded and
// signed, and while a payment is checked and made, so neither can happen
// in the middle of the other. The functions passed to it must not call it.
//
// It does not check that a write is signed only over a final state of its
// source, which spec 9.5 also requires.
type QuietPeriod struct {
	mu     sync.Mutex
	chain  Finality
	store  WriteStore
	writes map[FloorKey][]wire.OutPoint
}

// NewQuietPeriod returns the quiet period held in store.
func NewQuietPeriod(chain Finality, store WriteStore) (*QuietPeriod, error) {
	if chain == nil || store == nil {
		return nil, errors.New("txn: a quiet period needs a view of " +
			"the chain and a store")
	}
	stored, err := store.Load()
	if err != nil {
		return nil, err
	}
	writes := make(map[FloorKey][]wire.OutPoint, len(stored))
	for key, outs := range stored {
		writes[key] = slices.Clone(outs)
	}
	return &QuietPeriod{chain: chain, store: store, writes: writes}, nil
}

// SignWrite records a write durably and then calls sign, which must sign
// only a transaction that spends op. leaves are the source's leaf before the
// write and after it, whichever exist. A recipient must use this for every
// transaction it signs that changes a source it is paid from. sign must also
// check that the replacement vouchers cover every payment released so far,
// which cannot change until it returns. If sign fails, the record stays.
func (q *QuietPeriod) SignWrite(treeID [32]byte, op wire.OutPoint,
	leaves []*tree.Leaf, sign func() error) error {

	q.mu.Lock()
	defer q.mu.Unlock()

	if err := q.record(treeID, op, leaves); err != nil {
		return err
	}
	return sign()
}

// record adds op to what may be spent by a write of each leaf. q.mu is held.
func (q *QuietPeriod) record(treeID [32]byte, op wire.OutPoint,
	leaves []*tree.Leaf) error {

	for _, leaf := range leaves {
		if leaf == nil {
			continue
		}
		key := leafKey(treeID, leaf)
		if slices.Contains(q.writes[key], op) {
			continue
		}

		// What has settled is dropped here too, since a leaf that is
		// never paid from is never checked by pay.
		outs, err := q.pending(key)
		if err != nil {
			return err
		}
		if err := q.put(key, append(outs, op)); err != nil {
			return err
		}
	}
	return nil
}

// pending returns a new slice of the recorded outputs that have not settled.
// q.mu is held.
func (q *QuietPeriod) pending(key FloorKey) ([]wire.OutPoint, error) {
	var outs []wire.OutPoint
	for _, op := range q.writes[key] {
		settled, err := q.chain.Settled(op)
		if err != nil {
			return nil, fmt.Errorf("txn: quiet period: %w", err)
		}
		if !settled {
			outs = append(outs, op)
		}
	}
	return outs, nil
}

func (q *QuietPeriod) put(key FloorKey, outs []wire.OutPoint) error {
	if err := q.store.Put(key, slices.Clone(outs)); err != nil {
		return fmt.Errorf("txn: quiet period: %w", err)
	}
	q.writes[key] = outs
	return nil
}

// pay calls act, which makes a new payment from src, unless a write of src
// is not final or src is not in the latest final state.
func (q *QuietPeriod) pay(src Source, act func() error) error {
	if src.Leaf == nil {
		return errors.New("txn: no source leaf")
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	// The order matters, since a block may arrive between the two. Once a
	// write has settled, the latest final state includes its outcome. If
	// Current were asked first, the write could settle just after it, and
	// src would be the leaf from before the write.
	outs, err := q.pending(leafKey(src.TreeID, src.Leaf))
	if err != nil {
		return err
	}
	if len(outs) > 0 {
		return ErrQuiet
	}
	current, err := q.chain.Current(src.OutPoint)
	if err != nil {
		return fmt.Errorf("txn: quiet period: %w", err)
	}
	if !current {
		return ErrNotFinal
	}
	return act()
}

// ReleasePreimage is the recipient's check before it gives a payment's
// preimage to the operator. It calls release, which sends the preimage, only
// if src is in the latest final state, no write of src is pending, and
// voucherSig is a hash-locked merge voucher that lowers src to floor and is
// redeemed with this preimage. release must first record the payment
// durably as released, for later replacement vouchers to cover. The caller
// makes the other checks of spec 9.6.3 rule 2 first: the settled level, the
// deadlines, the leaves of the pair, one release at a time, and that floor is
// 0 or at least DUST_MIN, since no other level can be redeemed. A preimage
// that is known to have been sent can be sent again without this. One that
// was recorded as released but may not have been sent, for example after a
// crash, needs all of these checks again. The record still counts as a
// release for replacement vouchers.
func (q *QuietPeriod) ReleasePreimage(src Source, floor uint64,
	voucherSig []byte, preimage [32]byte, release func() error) error {

	return q.pay(src, func() error {
		if floor >= src.Leaf.Amount {
			return fmt.Errorf("txn: the level %d is not below the "+
				"source's %d", floor, src.Leaf.Amount)
		}
		hash := sha256.Sum256(preimage[:])
		msg := tree.VoucherMMsg(src.TreeID, src.Leaf, floor, &hash)
		err := VerifySchnorr(src.Leaf.OwnerKey, msg[:], voucherSig)
		if err != nil {
			return fmt.Errorf("txn: merge voucher: %w", err)
		}
		return release()
	})
}

// changedLeaves returns every leaf a step from cur to next changes, as it was
// and as it becomes, except those of a 7.9 rule 8 transfer. A transfer pays
// the recipient and is not a write in the sense of the quiet period.
func (r rules) changedLeaves(cur, next *tree.Tree) []*tree.Leaf {
	var leaves []*tree.Leaf
	for pos, old := range cur.Leaves {
		leaf := next.Leaves[pos]
		same := leaf != nil &&
			bytes.Equal(old.Serialize(), leaf.Serialize())
		if same || r.transferred(cur, next, pos&^1) {
			continue
		}
		leaves = append(leaves, old, leaf)
	}
	for pos, leaf := range next.Leaves {
		if cur.Leaves[pos] == nil {
			leaves = append(leaves, leaf)
		}
	}
	return leaves
}

// transferred reports whether the pair whose left leaf is at pos changes only
// by a 7.9 rule 8 transfer. BuildRewrite has already checked who owns the
// target and that it is not reclaimable.
func (r rules) transferred(cur, next *tree.Tree, pos uint64) bool {
	src, tgt := cur.Leaves[pos], cur.Leaves[pos|1]
	newSrc, newTgt := next.Leaves[pos], next.Leaves[pos|1]
	return r.reclaimable(src) &&
		amountOnlyChange(src, newSrc) && amountOnlyChange(tgt, newTgt) &&
		newSrc.Amount < src.Amount &&
		newTgt.Amount > tgt.Amount &&
		src.Amount-newSrc.Amount == newTgt.Amount-tgt.Amount
}
