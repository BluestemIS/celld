package executor

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUpdateEnd(t *testing.T) {
	lost := errors.New("connection reset")
	const loaded = "LoadState=loaded\nActiveState="
	for name, c := range map[string]struct {
		says []string // "" is no answer. The last one repeats
		want error
		asks int
	}{
		"goes on and ends well":  {[]string{"", loaded + "activating", loaded + "activating", loaded + "deactivating", loaded + "inactive\n"}, nil, 5},
		"goes on and fails":      {[]string{loaded + "activating", loaded + "failed"}, lost, 2},
		"failed at once":         {[]string{loaded + "failed"}, lost, 1},
		"no such unit":           {[]string{"LoadState=not-found\nActiveState=inactive"}, lost, 1},
		"systemd stays silent":   {[]string{""}, lost, 30},
		"silence, then the work": {[]string{"", "", loaded + "activating", "", loaded + "inactive"}, nil, 5},
	} {
		t.Run(name, func(t *testing.T) {
			asks := 0
			err := updateEnd(context.Background(), lost, time.Microsecond, func() (string, error) {
				s := c.says[min(asks, len(c.says)-1)]
				asks++
				if s == "" {
					return "", errors.New("no answer")
				}
				return s, nil
			})
			if err != c.want || asks != c.asks {
				t.Errorf("%v after %d questions", err, asks)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := updateEnd(ctx, lost, time.Hour, func() (string, error) { return loaded + "activating", nil }); err != lost {
		t.Error(err)
	}
}
