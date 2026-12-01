//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package msg

import (
	"errors"
	"os"
)

// lockFile refuses: without a lock, two writers could overwrite each other's
// records, and a reused nonce reveals the key.
func lockFile(*os.File) error {
	return errors.New("no file locking on this platform")
}
