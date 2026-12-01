package msg

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testJournal(t *testing.T) *FileNonceJournal {
	t.Helper()
	j, err := OpenFileNonceJournal(filepath.Join(t.TempDir(), "nonces"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

// testUse is a distinct nonce per role.
func testUse(role SigRole) NonceUse {
	var use NonceUse
	use.Nonce[0], use.Session[0] = byte(role)+1, byte(role)+1
	return use
}

// TestNonceSurvivesRestart signs, loses the process and tries again in a new
// round. The same session may be retransmitted. A different proposal for the
// same state must be refused, which the round's own sent flag cannot do.
func TestNonceSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces")
	id := testOpen().ChanID()
	sig := &StateSig{ChanID: id, StateNum: 2, Role: RoleSettle}
	start := func() (*SigningRound, *FileNonceJournal) {
		j, err := OpenFileNonceJournal(path)
		if err != nil {
			t.Fatal(err)
		}
		r, err := NewSigningRound(id, 1, 2, 1_700_000_000, j)
		if err != nil {
			t.Fatal(err)
		}
		return r, j
	}

	var (
		nonce, agg [PubNonceLen]byte
		key        [32]byte
	)
	nonce[0], agg[0], key[0] = 2, 3, 4
	use := func(msg byte) NonceUse {
		return NonceUse{
			Nonce:   nonce,
			Session: SigningSession(agg, key, [32]byte{msg}),
		}
	}

	r, j := start()
	if err := r.Send(sig, use(1)); err != nil {
		t.Fatalf("first send: %v", err)
	}
	// The crash: the round is gone and only the file is left.
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}

	r, j = start()
	if err := r.Send(sig, use(2)); !errors.Is(err, ErrNonceReuse) {
		t.Fatalf("new message after restart = %v, want ErrNonceReuse", err)
	}
	otherAgg := agg
	otherAgg[0]++
	changed := NonceUse{
		Nonce:   nonce,
		Session: SigningSession(otherAgg, key, [32]byte{1}),
	}
	if err := r.Send(sig, changed); !errors.Is(err, ErrNonceReuse) {
		t.Fatalf("new aggregate nonce = %v, want ErrNonceReuse", err)
	}
	if err := r.Send(sig, use(1)); err != nil {
		t.Fatalf("retransmission after restart: %v", err)
	}
	// A second round object for the same state, without a crash.
	r2, err := NewSigningRound(id, 1, 2, 1_700_000_000, j)
	if err != nil {
		t.Fatal(err)
	}
	if err := r2.Send(sig, use(2)); !errors.Is(err, ErrNonceReuse) {
		t.Fatalf("second round = %v, want ErrNonceReuse", err)
	}

	// The guard removed: with a journal that forgets, the second message
	// is signed. That is what the checks above rely on.
	fresh, err := NewSigningRound(id, 1, 2, 1_700_000_000, testJournal(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.Send(sig, use(2)); err != nil {
		t.Fatalf("without the saved record: %v", err)
	}

	if _, err := NewSigningRound(id, 1, 2, 1_700_000_000, nil); err == nil {
		t.Fatal("NewSigningRound accepted no journal")
	}
	bare := &SigningRound{ChanID: id, StateNum: 2}
	if err := bare.Send(sig, use(1)); !errors.Is(err, errNoJournal) {
		t.Fatalf("round with no journal = %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Bind(use(1)); err == nil {
		t.Fatal("a closed journal bound a nonce")
	}
}

// TestNonceJournalFile checks recovery at every point a crash can cut the last
// record, and that a record that contradicts an earlier one is refused.
func TestNonceJournalFile(t *testing.T) {
	a, b := testUse(RoleSettle), testUse(RoleUpdate)
	rec := func(u NonceUse) []byte {
		return append(append([]byte{}, u.Nonce[:]...), u.Session[:]...)
	}
	for cut := 0; cut <= nonceRecordLen; cut++ {
		path := filepath.Join(t.TempDir(), "nonces")
		data := append(rec(a), rec(b)[:cut]...)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		j, err := OpenFileNonceJournal(path)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		other := a
		other.Session[31]++
		if err := j.Bind(other); !errors.Is(err, ErrNonceReuse) {
			t.Fatalf("cut %d: whole record forgotten: %v", cut, err)
		}
		// A torn record was never bound, so its nonce is free, and what
		// is written next must not join on to the torn bytes.
		free := b
		free.Session[31]++
		err = j.Bind(free)
		if torn := cut < nonceRecordLen; torn != (err == nil) {
			t.Fatalf("cut %d: bind = %v", cut, err)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() != 2*nonceRecordLen {
			t.Fatalf("cut %d: file is %d bytes", cut, info.Size())
		}
	}

	path := filepath.Join(t.TempDir(), "nonces")
	clash := a
	clash.Session[0]++
	data := append(rec(a), rec(clash)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileNonceJournal(path); !errors.Is(err, ErrNonceReuse) {
		t.Fatalf("contradictory journal = %v", err)
	}
}

// TestNonceJournalLock checks that a journal file can be open only once. Two
// writers would start at the same offset, so one record would overwrite the
// other and its nonce would be free to sign again after a restart.
func TestNonceJournalLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces")
	j, err := OpenFileNonceJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := OpenFileNonceJournal(path); err == nil {
		_ = second.Close()
		t.Fatal("the journal was opened twice")
	}
	use := testUse(RoleSettle)
	if err := j.Bind(use); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}

	// Closing releases the lock, and the refused open changed nothing.
	j, err = OpenFileNonceJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	use.Session[31]++
	if err := j.Bind(use); !errors.Is(err, ErrNonceReuse) {
		t.Fatalf("binding after reopening = %v", err)
	}
}
