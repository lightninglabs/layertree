package msg

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// ErrNonceReuse is returned when a MuSig2 nonce would sign a second session.
var ErrNonceReuse = errors.New("msg: nonce already bound to another session")

// NonceUse is one use of a local MuSig2 nonce. Session identifies everything
// the partial signature depends on apart from the nonce itself, so two uses
// with the same Session produce the same partial signature.
type NonceUse struct {
	// Nonce is the party's own public nonce for this signature.
	Nonce [PubNonceLen]byte

	// Session is SigningSession's digest.
	Session [32]byte
}

// SigningSession is the digest of what a MuSig2 partial signature depends on:
// the aggregate nonce, the aggregate key after tweaks and the message. A
// change in any of them changes the challenge, and two challenges under one
// nonce give away the signing key.
func SigningSession(aggNonce [PubNonceLen]byte, aggKey, msg [32]byte) [32]byte {
	h := sha256.New()
	h.Write(aggNonce[:])
	h.Write(aggKey[:])
	h.Write(msg[:])

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NonceJournal records which session each local nonce signs (C.3.6).
//
// Bind must be atomic, and when it returns nil the binding must survive a
// crash. Binding the same session again succeeds, which is what makes a
// retransmission after a restart safe. Any other session returns
// ErrNonceReuse. One journal must cover every signer that shares a key.
type NonceJournal interface {
	Bind(use NonceUse) error
}

const nonceRecordLen = PubNonceLen + 32

// FileNonceJournal is a NonceJournal in an append-only file. It holds a lock
// on the file while it is open, since a second writer would start at the same
// offset and overwrite records.
type FileNonceJournal struct {
	mu    sync.Mutex
	file  *os.File
	bound map[[PubNonceLen]byte][32]byte

	// broken is set by a failed write. What reached the disk is then
	// unknown, so the journal refuses everything until it is reopened.
	broken error
}

// OpenFileNonceJournal opens the journal at path, creating it if it does not
// exist. A record cut short by a crash is dropped: Bind had not returned, so
// its signature was never released.
func OpenFileNonceJournal(path string) (*FileNonceJournal, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(file); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("msg: nonce journal %s is in use or "+
			"cannot be locked: %w", path, err)
	}
	j := &FileNonceJournal{
		file: file, bound: make(map[[PubNonceLen]byte][32]byte),
	}
	err = j.load()
	if err == nil {
		// The file's own directory entry must be durable too, or a crash
		// soon after the first open could lose every binding in it.
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return j, nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (j *FileNonceJournal) load() error {
	data, err := io.ReadAll(j.file)
	if err != nil {
		return err
	}
	whole := len(data) - len(data)%nonceRecordLen
	for rec := data[:whole]; len(rec) > 0; rec = rec[nonceRecordLen:] {
		var use NonceUse
		copy(use.Nonce[:], rec)
		copy(use.Session[:], rec[PubNonceLen:])
		if old, ok := j.bound[use.Nonce]; ok && old != use.Session {
			return fmt.Errorf("msg: nonce journal is corrupt: %w",
				ErrNonceReuse)
		}
		j.bound[use.Nonce] = use.Session
	}
	if err := j.file.Truncate(int64(whole)); err != nil {
		return err
	}
	if _, err := j.file.Seek(int64(whole), io.SeekStart); err != nil {
		return err
	}
	return j.file.Sync()
}

// Bind implements NonceJournal.
func (j *FileNonceJournal) Bind(use NonceUse) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.broken != nil {
		return fmt.Errorf("msg: nonce journal must be reopened: %w",
			j.broken)
	}
	if old, ok := j.bound[use.Nonce]; ok {
		if old != use.Session {
			return ErrNonceReuse
		}
		return nil
	}
	rec := append(use.Nonce[:len(use.Nonce):len(use.Nonce)], use.Session[:]...)
	_, err := j.file.Write(rec)
	if err == nil {
		err = j.file.Sync()
	}
	if err != nil {
		j.broken = err
		return err
	}
	j.bound[use.Nonce] = use.Session
	return nil
}

// Close closes the journal's file.
func (j *FileNonceJournal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.broken = os.ErrClosed
	return j.file.Close()
}
