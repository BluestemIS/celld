package executor

import "testing"

func TestSettled(t *testing.T) {
	for out, want := range map[string]bool{
		"Job=\nActiveState=active\n":       true,
		"ActiveState=failed\n":             true,
		"ActiveState=inactive\nJob=0\n":    true,
		"Job=4711\nActiveState=active\n":   false,
		"Job=\nActiveState=activating\n":   false,
		"Job=\nActiveState=deactivating\n": false,
		"":                                 false,
	} {
		if _, err := settled(out); (err == nil) != want {
			t.Errorf("%q: %v", out, err)
		}
	}
}
