package executor

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

const (
	restartTimeout = 5 * time.Minute  // for the host to go down
	restartGivenUp = 15 * time.Minute // a host that is still up then does not go down any more
	scanAge        = 3 * time.Hour
	peerAge        = 2 * time.Minute
)

// Restarter is an actuator that can restart the host. It returns when the shutdown has begun.
type Restarter interface {
	RestartHost(ctx context.Context) error
}

// Group is what the executor asks the mesh about the hosts that must not be down together. *nervous.Client is one.
type Group interface {
	ListHeartbeats() ([]protocol.Heartbeat, error)
	FullStrength() error // an error if a broker or one of its copies is missing
}

var bootTime = selfcare.BootTime // changed in tests

func (u UpdatePolicy) check(host string) error {
	switch {
	case !u.Restart:
		return nil
	case u.ScanFile == "":
		return errors.New("restart needs scan_file")
	case len(u.Group) > 0 && !slices.Contains(u.Group, host):
		return fmt.Errorf("group does not name %s", host)
	}
	if _, err := (selfcare.Config{RestartDays: u.RestartDays}).RestartDay(time.Now()); err != nil {
		return err
	}
	return u.Hypervisor.check(u)
}

// handleRestartHost restarts the host after updates. The caller names nothing and is not believed: whether a restart is
// needed says the scan, which root has written, and whether the others are up says the mesh.
func (s *Server) handleRestartHost(ctx context.Context, peer PeerCred, req Request, deny func(string, string) Response) Response {
	if s.deps.Gate == nil || !s.deps.Gate.Allow(OpRestartHost, "host") {
		return deny("mode", "authority denied operation")
	}
	if err := s.checkHostResource(req.ResourceID, "host", "restart"); err != nil {
		return deny("resource", err.Error())
	}
	if req.Params != (Params{}) {
		return deny("params", "restart_host takes no parameters")
	}
	if s.cfg.SelfUpdate == nil || !s.cfg.SelfUpdate.Restart || s.leases == nil {
		return deny("allowlist", "this host does not restart itself")
	}
	if in, err := s.cfg.SelfUpdate.open(time.Now()); err != nil || !in {
		return deny("window", "outside of the maintenance window")
	}
	if ok, err := (selfcare.Config{RestartDays: s.cfg.SelfUpdate.RestartDays}).RestartDay(time.Now()); err != nil || !ok {
		return deny("window", "this host does not restart itself on this day")
	}
	down, ok := s.deps.Actuator.(Restarter)
	if !ok {
		return deny("unsupported", "no restart on this system")
	}
	if err := s.mayGoDown(); err != nil {
		return deny(approvalReason(err), approvalDetail(err))
	}
	charges := []budget.Charge{{Key: "restart-host", Max: 1, Window: 20 * time.Hour}}
	// Asked again with the lease: from then on no other host of the group begins.
	return s.executeGated(ctx, peer, req, "host", charges, s.mayGoDown, deny, func(ctx context.Context) error {
		if err := down.RestartHost(ctx); err != nil {
			return err
		}
		log.Printf("executor host=%s: the host restarts", s.cfg.Host)
		<-ctx.Done() // systemd ends this process on the way down
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("the host is still up after %s", downTime(s.hypervisor() != nil))
		}
		return ctx.Err()
	})
}

func (s *Server) mayGoDown() error {
	no := func(reason, format string, a ...any) error { return &Denied{reason, fmt.Sprintf(format, a...)} }
	u, now := s.cfg.SelfUpdate, time.Now()
	scan, err := selfcare.ReadScan(u.ScanFile)
	switch {
	case err != nil:
		return no("scan", "package scan unreadable: %v", err)
	case now.Sub(scan.At) > scanAge || scan.At.Sub(now) > 5*time.Minute:
		return no("scan", "package scan is not current")
	case !startedBefore(scan.At):
		return no("scan", "package scan is from before the last start of the host")
	case !scan.Reboot:
		return no("not_needed", "the package scan asks for no restart")
	}
	if u.Hypervisor != nil {
		return s.guestsMayGoDown(now)
	}
	if len(u.Group) == 0 {
		return nil
	}
	mesh, ok := s.mesh.(Group)
	if !ok {
		return no("group", "nobody knows how the group is")
	}
	if err := mesh.FullStrength(); err != nil {
		return no("group", "%v", err)
	}
	beats, err := mesh.ListHeartbeats()
	if err != nil {
		return no("group", "peers unknown: %v", err)
	}
	for _, name := range u.Group {
		if name == s.cfg.Host {
			continue
		}
		i := slices.IndexFunc(beats, func(h protocol.Heartbeat) bool { return h.Host == name })
		switch {
		case i < 0 || now.Sub(beats[i].Timestamp) > peerAge:
			return no("group", "peer %s is not heard", name)
		case !beats[i].Healthy:
			return no("group", "peer %s is unhealthy", name)
		case beats[i].Care != nil && beats[i].Care.Update != "" && beats[i].Care.Update != selfcare.OK:
			return no("group", "the update of peer %s is %s", name, beats[i].Care.Update)
		}
	}
	return s.noHypervisorGoesDown(beats)
}

func startedBefore(t time.Time) bool {
	boot, err := bootTime()
	return err == nil && boot.Before(t)
}

// restarted tells whether the host has started since w began. The first seconds count for w: clocks are set at boot.
func restarted(w lease.Work) (bool, error) {
	boot, err := bootTime()
	return err == nil && boot.After(w.Since), err
}

func (s *Server) settledRestart(w lease.Work) (string, error) {
	done, err := restarted(w)
	switch {
	case done:
		return journal.HostRestarted, nil
	case time.Since(w.Since) > s.givenUp():
		return "the host did not restart", nil
	case err != nil:
		return "", err
	}
	return "", errors.New("the host may still go down")
}

// reclaim lets go of the lease that this host still holds from before its own restart.
func (s *Server) reclaim() {
	if s.cfg.SelfUpdate == nil || !s.cfg.SelfUpdate.Restart {
		return
	}
	err := s.leases.Host(s.cfg.Host, s.cfg.Hypervisor).Reclaim(func(w lease.Work) bool {
		done, _ := restarted(w)
		return w.Op == OpRestartHost && done
	})
	if err != nil {
		log.Printf("rhizod: %v", err)
	}
}
