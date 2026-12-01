package msg

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/roasbeef/layertree/script"
	"github.com/roasbeef/layertree/tree"
)

// TLV types for JoinOffer (spec 9.2).
const (
	TypeJoinTaptreeRoot tlv.Type = 0
	TypeJoinRootHash    tlv.Type = 1
	TypeJoinTotal       tlv.Type = 2
	TypeJoinLeaf        tlv.Type = 3
	TypeJoinSubtreePath tlv.Type = 4
	TypeJoinGraftPath   tlv.Type = 5
	TypeJoinNewNode     tlv.Type = 6
	TypeJoinUnsignedTx  tlv.Type = 7
)

// JoinOffer is the operator's offer to a joining member (spec 9.2): "the
// operator sends the unsigned tx, the member's leaf, the member's path
// within the grafted subtree, the path of the graft point, r and m".
type JoinOffer struct {
	// TaptreeRoot is m, the taptree root of the tree's script set (spec
	// 6.3), which names the rules the member is joining under and is
	// what TREE_SPK(r, m) commits to. It is not tree_id (6.2), the
	// voucher binding the CLAIM scripts carry: the offer does not carry
	// that, and a member learns it from the published creation
	// parameters (9.6).
	TaptreeRoot [32]byte

	// RootHash is the current (pre-graft) tree root's hash.
	RootHash [32]byte

	// Total is the current (pre-graft) tree root's sum.
	Total uint64

	// Leaf is the member's own leaf.
	Leaf tree.Leaf

	// SubtreePath is the member's leaf's path within the grafted
	// subtree. It is nil for a single-leaf join, where NewNode is just
	// the member's own leaf node.
	SubtreePath *Proof

	// GraftPath is the path, in the current (pre-graft) tree, from the
	// empty node the new subtree replaces up to the root.
	GraftPath *Proof

	// NewNode is the grafted subtree's root (hash, sum) - for a
	// single-leaf join this is the member leaf's own node.
	NewNode tree.Node

	// UnsignedTx is the serialized (wire.MsgTx) unsigned funding/graft
	// transaction.
	UnsignedTx []byte
}

// encodeEmbeddedProof serializes a Proof to a standalone byte blob suitable
// for embedding as an opaque TLV record.
func encodeEmbeddedProof(p *Proof) ([]byte, error) {
	var buf bytes.Buffer
	if err := p.Encode(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Encode serializes the join offer as a TLV stream. SubtreePath and
// GraftPath are embedded as nested TLV blobs; a nil SubtreePath is simply
// omitted (spec: "nil for a single-leaf join").
func (j *JoinOffer) Encode(w io.Writer) error {
	taptreeRoot, rootHash := j.TaptreeRoot, j.RootHash
	total := j.Total
	newNode := j.NewNode
	unsignedTx := j.UnsignedTx

	records := []tlv.Record{
		tlv.MakePrimitiveRecord(TypeJoinTaptreeRoot, &taptreeRoot),
		tlv.MakePrimitiveRecord(TypeJoinRootHash, &rootHash),
		tlv.MakePrimitiveRecord(TypeJoinTotal, &total),
		leafRecord(TypeJoinLeaf, &j.Leaf),
	}

	var subtreeBytes []byte
	if j.SubtreePath != nil {
		b, err := encodeEmbeddedProof(j.SubtreePath)
		if err != nil {
			return err
		}
		subtreeBytes = b
		records = append(records, boundedVarBytes(
			TypeJoinSubtreePath, &subtreeBytes, maxProofLen,
		))
	}

	var graftBytes []byte
	if j.GraftPath != nil {
		b, err := encodeEmbeddedProof(j.GraftPath)
		if err != nil {
			return err
		}
		graftBytes = b
		records = append(records, boundedVarBytes(
			TypeJoinGraftPath, &graftBytes, maxProofLen,
		))
	}

	records = append(records,
		nodeRecord(TypeJoinNewNode, &newNode),
		boundedVarBytes(TypeJoinUnsignedTx, &unsignedTx, maxTxLen),
	)

	// TypeJoinTaptreeRoot..TypeJoinUnsignedTx are strictly increasing whether
	// or not the optional SubtreePath/GraftPath records are present, so
	// records is already canonically ordered.
	stream, err := tlv.NewStream(records...)
	if err != nil {
		return err
	}

	return stream.Encode(w)
}

// Decode deserializes a join offer from a TLV stream produced by Encode.
// It reads at most maxJoinOfferLen bytes of r, zeros j on entry, and requires
// every mandatory record (only SubtreePath is optional, omitted on a
// single-leaf join).
func (j *JoinOffer) Decode(r io.Reader) error {
	*j = JoinOffer{}
	var (
		tmp                                  JoinOffer
		subtreeBytes, graftBytes, unsignedTx []byte
	)

	records := []tlv.Record{
		tlv.MakePrimitiveRecord(TypeJoinTaptreeRoot, &tmp.TaptreeRoot),
		tlv.MakePrimitiveRecord(TypeJoinRootHash, &tmp.RootHash),
		tlv.MakePrimitiveRecord(TypeJoinTotal, &tmp.Total),
		leafRecord(TypeJoinLeaf, &tmp.Leaf),
		boundedVarBytes(TypeJoinSubtreePath, &subtreeBytes, maxProofLen),
		boundedVarBytes(TypeJoinGraftPath, &graftBytes, maxProofLen),
		nodeRecord(TypeJoinNewNode, &tmp.NewNode),
		boundedVarBytes(TypeJoinUnsignedTx, &unsignedTx, maxTxLen),
	}

	err := decodeChan(
		r, maxJoinOfferLen, "JoinOffer", records, TypeJoinSubtreePath,
	)
	if err != nil {
		return err
	}
	if tmp.Total >= tree.MaxSum {
		return fmt.Errorf("msg: join offer total %d is not below 2^51",
			tmp.Total)
	}
	tmp.UnsignedTx = unsignedTx

	if subtreeBytes != nil {
		p := &Proof{}
		if err := p.Decode(bytes.NewReader(subtreeBytes)); err != nil {
			return fmt.Errorf("msg: decoding subtree path: %w", err)
		}
		tmp.SubtreePath = p
	}

	p := &Proof{}
	if err := p.Decode(bytes.NewReader(graftBytes)); err != nil {
		return fmt.Errorf("msg: decoding graft path: %w", err)
	}
	tmp.GraftPath = p

	*j = tmp
	return nil
}

type joinVerifyConfig struct {
	hasDepth    bool
	depth       uint8
	ccv         bool
	c0          bool
	sparse      bool
	hasOptionsM bool
	optionsM    [32]byte
}

// VerifyOption configures tier, profile and depth checks in
// JoinOffer.VerifyMember.
type VerifyOption func(*joinVerifyConfig) error

// WithDepth binds GraftPath.Depth to expectedDepth (spec 9.2).
func WithDepth(expectedDepth uint8) VerifyOption {
	return func(c *joinVerifyConfig) error {
		if expectedDepth == 0 || expectedDepth > MaxProofDepth {
			return fmt.Errorf("msg: expected depth %d out of range [1, %d]",
				expectedDepth, MaxProofDepth)
		}
		c.hasDepth = true
		c.depth = expectedDepth
		return nil
	}
}

// WithCCV checks output 0 against TREE_SPK_CCV(r', m) for CCV and CCV0 trees
// (spec 4.6, 6.3).
func WithCCV() VerifyOption {
	return func(c *joinVerifyConfig) error {
		c.ccv = true
		return nil
	}
}

// WithC0 enables 0xC0 tier checks (MidTierMaxSum and, in sparse mode,
// Leaf.PosLoMinimal, spec 4.5).
func WithC0() VerifyOption {
	return func(c *joinVerifyConfig) error {
		c.c0 = true
		return nil
	}
}

// WithSparse enables sparse-profile join checks (height-0 single-leaf graft
// at the leaf's derived position, spec 5.4, 7.3).
func WithSparse() VerifyOption {
	return func(c *joinVerifyConfig) error {
		c.sparse = true
		return nil
	}
}

// WithTreeOptions configures depth, tier, numerics, profile and expected
// taptree root directly from one of the script.*TreeOptions types.
func WithTreeOptions(depth int, treeOpts any) VerifyOption {
	return func(c *joinVerifyConfig) error {
		if depth < 1 || depth > int(MaxProofDepth) {
			return fmt.Errorf("msg: depth %d out of range [1, %d]",
				depth, MaxProofDepth)
		}
		c.hasDepth = true
		c.depth = uint8(depth)
		c.hasOptionsM = true
		switch o := treeOpts.(type) {
		case script.FullTreeOptions:
			c.sparse = o.Sparse
			c.optionsM = o.TapTreeRoot(depth)
		case *script.FullTreeOptions:
			if o == nil {
				return errors.New("msg: nil FullTreeOptions")
			}
			c.sparse = o.Sparse
			c.optionsM = o.TapTreeRoot(depth)
		case script.MidTreeOptions:
			c.c0 = true
			c.sparse = o.Sparse
			c.optionsM = o.TapTreeRoot(depth)
		case *script.MidTreeOptions:
			if o == nil {
				return errors.New("msg: nil MidTreeOptions")
			}
			c.c0 = true
			c.sparse = o.Sparse
			c.optionsM = o.TapTreeRoot(depth)
		case script.MinTreeOptions:
			c.c0 = true
			c.optionsM = o.TapTreeRoot(depth)
		case *script.MinTreeOptions:
			if o == nil {
				return errors.New("msg: nil MinTreeOptions")
			}
			c.c0 = true
			c.optionsM = o.TapTreeRoot(depth)
		case script.CCVTreeOptions:
			c.ccv = true
			c.c0 = o.C0
			c.sparse = o.Sparse
			c.optionsM = o.TapTreeRoot(depth)
		case *script.CCVTreeOptions:
			if o == nil {
				return errors.New("msg: nil CCVTreeOptions")
			}
			c.ccv = true
			c.c0 = o.C0
			c.sparse = o.Sparse
			c.optionsM = o.TapTreeRoot(depth)
		default:
			return fmt.Errorf("msg: unsupported tree options %T",
				treeOpts)
		}
		return nil
	}
}

// VerifyMember performs the checks of spec 9.2 step 3 that the message
// alone supports: that Leaf satisfies spec 5.2 (and 0xC0 sparse/sum bounds
// when configured), that the member's leaf folds up (via SubtreePath, which
// must have exactly GraftPath.Height levels, or directly if it is nil and the
// graft is at height 0) to NewNode, that GraftPath folds the empty node it
// replaces up to the pre-graft root (RootHash, Total), and that UnsignedTx
// parses with output 0 paying TREE_SPK(r', m) (or TREE_SPK_CCV(r', m) with
// WithCCV / CCVTreeOptions) holding Total + NewNode.Sum.
//
// On success it returns the post-graft root.
func (j *JoinOffer) VerifyMember(expectedM [32]byte,
	opts ...VerifyOption) (tree.Node, error) {

	var cfg joinVerifyConfig
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return tree.Node{}, err
		}
	}
	if cfg.hasOptionsM && expectedM != cfg.optionsM {
		return tree.Node{}, errors.New("msg: expectedM does not match " +
			"the supplied tree options")
	}
	if j.TaptreeRoot != expectedM {
		return tree.Node{}, fmt.Errorf("msg: join offer's taptree root " +
			"is not the expected m")
	}
	if err := j.Leaf.Validate(); err != nil {
		return tree.Node{}, fmt.Errorf("msg: member leaf: %w", err)
	}
	if j.GraftPath == nil {
		return tree.Node{}, fmt.Errorf("msg: join offer is missing " +
			"its graft path")
	}
	if j.GraftPath.Depth == 0 || j.GraftPath.Depth > MaxProofDepth {
		return tree.Node{}, fmt.Errorf("msg: graft path depth %d out "+
			"of range [1, %d]", j.GraftPath.Depth, MaxProofDepth)
	}
	if cfg.hasDepth && j.GraftPath.Depth != cfg.depth {
		return tree.Node{}, fmt.Errorf("msg: graft path depth %d != "+
			"expected %d", j.GraftPath.Depth, cfg.depth)
	}
	if j.Total >= tree.MaxSum {
		return tree.Node{}, fmt.Errorf("msg: pre-graft total %d is "+
			"not below 2^51", j.Total)
	}

	depth := int(j.GraftPath.Depth)
	if cfg.sparse {
		if j.GraftPath.Height != 0 || j.SubtreePath != nil {
			return tree.Node{}, errors.New("msg: sparse join must " +
				"graft a single leaf at height 0")
		}
		if want := j.Leaf.Position(depth); j.GraftPath.Position != want {
			return tree.Node{}, fmt.Errorf("msg: sparse leaf "+
				"derives position %d, graft path is at %d",
				want, j.GraftPath.Position)
		}
		if cfg.c0 && !j.Leaf.PosLoMinimal(depth) {
			return tree.Node{}, fmt.Errorf("msg: sparse leaf does "+
				"not have a minimal pos_lo at depth %d "+
				"(spec 4.5)", depth)
		}
	}

	// 9.2 step 3(c): the subtree path must have exactly h levels, h being
	// the graft height, so that the leaf lands at depth D in the grafted
	// tree. JOIN_h checks only the slot and the sum, so an operator could
	// otherwise graft a bare leaf, or a shallower subtree, at height h and
	// leave the leaf h levels short of the depth every transition's path
	// takes, where nothing can ever consume it. A nil path is a bare leaf,
	// which only a height-0 graft may carry.
	switch {
	case j.SubtreePath == nil && j.GraftPath.Height != 0:
		return tree.Node{}, fmt.Errorf("msg: join offer grafts a bare "+
			"leaf at height %d", j.GraftPath.Height)

	case j.SubtreePath != nil && (j.SubtreePath.Height != 0 ||
		j.SubtreePath.Depth != j.GraftPath.Height):

		return tree.Node{}, fmt.Errorf("msg: subtree path runs from "+
			"height %d to %d, want a leaf path of %d levels (the "+
			"graft height)", j.SubtreePath.Height, j.SubtreePath.Depth,
			j.GraftPath.Height)
	}

	// The member's leaf must fold, via its subtree path (or directly, in
	// a single-leaf join), to the proposed grafted subtree root.
	leafNode := j.Leaf.Node()
	switch {
	case j.SubtreePath != nil:
		if !j.SubtreePath.Verify(leafNode, j.NewNode, j.GraftPath.Height, 0) {
			return tree.Node{}, fmt.Errorf("msg: member leaf " +
				"does not fold to the grafted subtree root")
		}

	case leafNode != j.NewNode:
		return tree.Node{}, fmt.Errorf("msg: member leaf does not " +
			"match the grafted subtree root")
	}

	// The graft path must fold the empty node it replaces up to the
	// pre-graft root (RootHash, Total).
	preGraftRoot := tree.Node{Hash: j.RootHash, Sum: j.Total}
	emptyNode := tree.EmptyNode(int(j.GraftPath.Height))
	if !j.GraftPath.Verify(
		emptyNode, preGraftRoot, j.GraftPath.Depth, j.GraftPath.Height,
	) {
		return tree.Node{}, fmt.Errorf("msg: graft path does not " +
			"fold the empty node to the pre-graft root")
	}

	// The post-graft root is obtained by folding NewNode up that same
	// path, and must carry the expected sum.
	path, err := j.GraftPath.Path()
	if err != nil {
		return tree.Node{}, err
	}
	newRoot, err := tree.Fold(j.NewNode, path)
	if err != nil {
		return tree.Node{}, err
	}
	wantSum, err := tree.AddSum(j.Total, j.NewNode.Sum)
	if err != nil {
		return tree.Node{}, err
	}
	if newRoot.Sum != wantSum {
		return tree.Node{}, fmt.Errorf("msg: new root sum %d != "+
			"total %d + new node sum %d", newRoot.Sum, j.Total,
			j.NewNode.Sum)
	}
	if newRoot.Sum >= tree.MaxSum {
		return tree.Node{}, fmt.Errorf("msg: new root sum %d is not "+
			"below 2^51", newRoot.Sum)
	}
	if cfg.c0 && (j.Total > tree.MidTierMaxSum ||
		newRoot.Sum > tree.MidTierMaxSum) {

		return tree.Node{}, fmt.Errorf("msg: tree total %d exceeds "+
			"the 0xC0 cap %d (spec 4.5)", newRoot.Sum,
			tree.MidTierMaxSum)
	}

	// 9.2 step 3(d): output 0 of the unsigned transaction recreates the
	// tree under r' and m with the whole new total, so the only thing
	// the member's input can fund is a tree that holds its leaf.
	r := bytes.NewReader(j.UnsignedTx)
	var tx wire.MsgTx
	if err := tx.Deserialize(r); err != nil {
		return tree.Node{}, fmt.Errorf("msg: unsigned tx: %w", err)
	}
	if r.Len() != 0 {
		return tree.Node{}, fmt.Errorf("msg: unsigned tx has %d "+
			"trailing bytes", r.Len())
	}
	if len(tx.TxIn) == 0 || len(tx.TxOut) == 0 {
		return tree.Node{}, fmt.Errorf("msg: unsigned tx has no " +
			"inputs or no outputs")
	}
	var wantSPK []byte
	if cfg.ccv {
		wantSPK, err = tree.CCVScriptPubKey(newRoot.Hash, expectedM)
	} else {
		wantSPK, err = tree.ScriptPubKey(newRoot.Hash, expectedM)
	}
	if err != nil {
		return tree.Node{}, err
	}
	out0 := tx.TxOut[0]
	if !bytes.Equal(out0.PkScript, wantSPK) || out0.Value != int64(newRoot.Sum) {
		return tree.Node{}, fmt.Errorf("msg: unsigned tx output 0 is "+
			"not the expected tree output holding %d "+
			"(spec 9.2 step 3(d))", newRoot.Sum)
	}

	return newRoot, nil
}
