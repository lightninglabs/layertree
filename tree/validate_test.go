package tree

import (
	"encoding/hex"
	"testing"
)

// TestValidateEvictAfter checks the spec 5.2 cap on evict_after. Every height
// below it is valid, including those with a negative-zero form, which the
// scripts handle (spec 10.6).
func TestValidateEvictAfter(t *testing.T) {
	var key [32]byte
	raw, err := hex.DecodeString(NUMSHex)
	if err != nil {
		t.Fatal(err)
	}
	copy(key[:], raw)

	leaf := Leaf{
		Amount: 1000, ExitKey: key, OwnerKey: key, EvictorKey: key,
	}
	for height, ok := range map[uint32]bool{
		0: true, 127: true, 128: true, 129: true,
		32_767: true, 32_768: true, 32_769: true,
		8_388_607: true, 8_388_608: true, 8_388_609: true,
		499_999_999: true, 500_000_000: false, 1 << 31: false,
	} {
		leaf.EvictAfter = height
		if err := leaf.Validate(); (err == nil) != ok {
			t.Errorf("evict_after %d: got %v, want valid %v",
				height, err, ok)
		}
	}
}
