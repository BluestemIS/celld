package node

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

const appTimeout = 5 * time.Second

// checkApps finds mistakes in the settings.
func checkApps(apps []AppConfig) error {
	seen := map[string]bool{}
	for _, a := range apps {
		u, err := url.Parse(a.URL)
		switch {
		case a.Name == "" || seen[a.Name]:
			return fmt.Errorf("apps: each needs a name of its own, %q", a.Name)
		case err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "":
			return fmt.Errorf("apps: %s needs an address with http or https", a.Name)
		}
		seen[a.Name] = true
	}
	return nil
}

// askApps asks all apps at the same time, so that one that hangs costs no more than a few seconds.
func (c *Node) askApps(ctx context.Context) []error {
	if len(c.cfg.Apps) == 0 {
		return nil
	}
	out := make([]error, len(c.cfg.Apps))
	var wg sync.WaitGroup
	for i, a := range c.cfg.Apps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.probeFn(ctx, a.URL, appTimeout)
			var u *url.Error
			if errors.As(err, &u) {
				err = u.Err // without the address, which is in the settings
			}
			out[i] = err
		}()
	}
	wg.Wait()
	return out
}

func (c *Node) appMetrics() string {
	if len(c.apps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# HELP rhizod_app_healthy 1 when the app answered at the last look.\n# TYPE rhizod_app_healthy gauge\n")
	for i, err := range c.apps {
		n := 1
		if err != nil {
			n = 0
		}
		fmt.Fprintf(&b, "rhizod_app_healthy{app=%q} %d\n", c.cfg.Apps[i].Name, n)
	}
	return b.String()
}
