package script

import (
	"testing"

	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// runNumeric executes a bare script at lock time 1 with a non-final input.
func runNumeric(t *testing.T, prog []byte, flags txscript.ScriptFlags) error {
	t.Helper()

	tx := wire.NewMsgTx(2)
	tx.LockTime = 1
	tx.AddTxIn(&wire.TxIn{})
	vm, err := txscript.NewEngine(prog, tx, 0, flags, nil, nil, 0, nil)
	if err != nil {
		return err
	}
	return vm.Execute()
}

// TestNegativeZeroIsANumber pins the 0xC0 number rules the simulator and spec
// 10.6 rely on to btcd. OP_NOT and OP_0NOTEQUAL test the number, not the
// bytes, so a negative zero is zero to both.
func TestNegativeZeroIsANumber(t *testing.T) {
	negZero := []byte{0x02, 0x00, 0x80}
	one := []byte{txscript.OP_1}
	tests := []struct {
		name string
		push []byte
		ops  []byte
		ok   bool
	}{
		{"not(-0)", negZero, []byte{txscript.OP_NOT}, true},
		{"0notequal(-0)", negZero,
			[]byte{txscript.OP_0NOTEQUAL, txscript.OP_NOT}, true},
		{"not(1)", one, []byte{txscript.OP_NOT}, false},
		{"0notequal(1)", one, []byte{txscript.OP_0NOTEQUAL}, true},
	}
	for _, tc := range tests {
		prog := append(append([]byte{}, tc.push...), tc.ops...)
		err := runNumeric(t, prog, 0)
		if (err == nil) != tc.ok {
			t.Errorf("%s: got %v, want success %v", tc.name, err,
				tc.ok)
		}
	}
}

// TestNegativeZeroLockTime shows why BIP-65's rejection of negative operands
// does not cover evict_after under 0xC0 (spec 10.6). The minimal encodings of
// the three affected heights fail at lock time 1. Their negative-zero
// encodings, which PADZ extends to the same le32 field, pass unless the
// MINIMALDATA relay policy is on, and NONNEG rejects them without it.
func TestNegativeZeroLockTime(t *testing.T) {
	const cltv = txscript.ScriptVerifyCheckLockTimeVerify
	lock := []byte{
		txscript.OP_CHECKLOCKTIMEVERIFY, txscript.OP_DROP,
		txscript.OP_1,
	}
	nonneg := []byte{
		txscript.OP_DUP, txscript.OP_DUP, txscript.OP_ABS,
		txscript.OP_EQUALVERIFY,
	}
	tests := []struct {
		height           int64
		negZero, minimal []byte
	}{
		{128, []byte{0x80}, []byte{0x80, 0x00}},
		{32_768, []byte{0x00, 0x80}, []byte{0x00, 0x80, 0x00}},
		{8_388_608, []byte{0x00, 0x00, 0x80},
			[]byte{0x00, 0x00, 0x80, 0x00}},
	}
	for _, tc := range tests {
		push := func(b []byte, rest ...[]byte) []byte {
			prog := append([]byte{byte(len(b))}, b...)
			for _, r := range rest {
				prog = append(prog, r...)
			}
			return prog
		}
		if runNumeric(t, push(tc.minimal, lock), cltv) == nil {
			t.Errorf("%d: the minimal encoding passed at lock "+
				"time 1", tc.height)
		}
		err := runNumeric(t, push(tc.negZero, lock), cltv)
		if err != nil {
			t.Errorf("%d: consensus rules refused negative "+
				"zero: %v", tc.height, err)
		}
		if runNumeric(t, push(tc.negZero, lock),
			cltv|txscript.ScriptVerifyMinimalData) == nil {

			t.Errorf("%d: MINIMALDATA allowed negative zero",
				tc.height)
		}
		if runNumeric(t, push(tc.negZero, nonneg, lock), cltv) == nil {
			t.Errorf("%d: NONNEG allowed negative zero", tc.height)
		}
	}
}
