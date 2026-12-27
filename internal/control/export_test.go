package control

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// SealStop signs any stop record, as a thief of the key could.
func SealStop(t *testing.T, key ed25519.PrivateKey, r StopRecord) []byte {
	out, err := seal(KeyStop, key, r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// SetClock changes the time that Init sees.
func SetClock(t *testing.T, at time.Time) {
	clock = func() time.Time { return at }
	t.Cleanup(func() { clock = time.Now })
}
