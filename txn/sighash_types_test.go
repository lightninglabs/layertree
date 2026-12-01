package txn

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// TestSimulatorHashTypes recomputes the simulator's signature messages with
// btcd, for every BIP-341 hash type. The builders only sign SIGHASH_DEFAULT,
// so the replayed transactions say nothing about the others.
// tools/test_conformance.py --write produces the file.
func TestSimulatorHashTypes(t *testing.T) {
	raw, err := os.ReadFile("../spec/sighash-types.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Version  int32  `json:"version"`
		Locktime uint32 `json:"locktime"`
		Index    int    `json:"index"`
		LeafHash string `json:"tapleaf_hash"`
		Inputs   []struct {
			Txid     string `json:"txid"`
			Vout     uint32 `json:"vout"`
			Sequence uint32 `json:"sequence"`
			Amount   int64  `json:"amount"`
			Spk      string `json:"spk"`
		} `json:"inputs"`
		Outputs []struct {
			Amount int64  `json:"amount"`
			Spk    string `json:"spk"`
		} `json:"outputs"`
		Sighash map[string]string `json:"sighash"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	types := []txscript.SigHashType{
		txscript.SigHashDefault, txscript.SigHashAll,
		txscript.SigHashNone, txscript.SigHashSingle,
		txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
		txscript.SigHashNone | txscript.SigHashAnyOneCanPay,
		txscript.SigHashSingle | txscript.SigHashAnyOneCanPay,
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for i, v := range vectors {
		tx := wire.NewMsgTx(v.Version)
		tx.LockTime = v.Locktime
		prev := make(map[wire.OutPoint]*wire.TxOut)
		for _, in := range v.Inputs {
			op := wire.OutPoint{Index: in.Vout}
			copy(op.Hash[:], unhex(in.Txid))
			tx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: op, Sequence: in.Sequence,
			})
			prev[op] = wire.NewTxOut(in.Amount, unhex(in.Spk))
		}
		for _, out := range v.Outputs {
			tx.AddTxOut(wire.NewTxOut(out.Amount, unhex(out.Spk)))
		}
		if len(v.Sighash) != len(types) {
			t.Fatalf("vector %d has %d hash types", i, len(v.Sighash))
		}

		fetcher := txscript.NewMultiPrevOutFetcher(prev)
		hashes := txscript.NewTxSigHashes(tx, fetcher)
		var leafHash chainhash.Hash
		copy(leafHash[:], unhex(v.LeafHash))
		for _, ht := range types {
			got, err := txscript.CalcTapscriptSignaturehash(
				hashes, ht, tx, v.Index, fetcher,
				txscript.NewTapLeaf(txscript.BaseLeafVersion, nil),
				txscript.WithBaseTapscriptVersion(
					blankCodeSep, leafHash[:],
				),
			)
			if err != nil {
				t.Fatal(err)
			}
			want := unhex(v.Sighash[fmt.Sprintf("%02x", uint8(ht))])
			if !bytes.Equal(got, want) {
				t.Errorf("vector %d, hash type %#02x: btcd %x, "+
					"simulator %x", i, uint8(ht), got, want)
			}
		}
	}
}
