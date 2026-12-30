package executor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/hyper"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// HypervisorPolicy tells the executor of a hypervisor where to find what the Warden has written down.
type HypervisorPolicy struct {
	ListFile      string `yaml:"list_file"`    // the guests that must run again after the restart
	RecoveryDir   string `yaml:"recovery_dir"` // open recoveries and armed snapshots of guests
	ReplicaPrefix string `yaml:"replica_prefix"`
	BackupUnit    string `yaml:"backup_unit,omitempty"` // copies the guests: no restart while it runs. As in the config of the Warden
}

func (p *HypervisorPolicy) check(u UpdatePolicy) error {
	switch {
	case p == nil:
		return nil
	case p.ListFile == "" || p.RecoveryDir == "" || p.ReplicaPrefix == "":
		return errors.New("hypervisor needs list_file, recovery_dir and replica_prefix")
	case len(u.Group) < 2:
		return errors.New("a hypervisor needs a group with the other one")
	case len(u.RestartDays) == 0:
		return errors.New("a hypervisor needs restart_days")
	}
	return nil
}

func (s *Server) hypervisor() *HypervisorPolicy {
	if s.cfg.SelfUpdate == nil {
		return nil
	}
	return s.cfg.SelfUpdate.Hypervisor
}

// downTime is how long a host may take to go down.
func downTime(hypervisor bool) time.Duration {
	if hypervisor {
		return hyper.DownTime
	}
	return restartTimeout
}

func (s *Server) givenUp() time.Duration {
	if s.hypervisor() != nil {
		return hyper.DownTime + 10*time.Minute
	}
	return restartGivenUp
}

// withGuests makes the lease last for a slow shutdown, and also excludes work on the hosts that have a broker.
func (s *Server) withGuests(r *lease.Resource) *lease.Resource {
	if v, f, err := s.look(); err == nil {
		r = r.Also(v.BrokerHosts(f)...)
	}
	return r.For(hyper.LeaseTime)
}

func (s *Server) look() (hyper.View, hyper.Facts, error) {
	mesh, ok := s.mesh.(hyper.Mesh)
	if !ok {
		return hyper.View{}, hyper.Facts{}, errors.New("nobody knows how the mesh is")
	}
	p := s.hypervisor()
	return hyper.Look(mesh, s.cfg.Host, p.ReplicaPrefix, p.RecoveryDir, s.cfg.SelfUpdate.Group), s.facts.Read(context.Background()), nil
}

// guestsMayGoDown looks at everything itself, as the Warden has. In addition the Warden must hold the leases on all
// guests: a guest that begins its update writes its own record first and reads these afterwards, and here it is the
// other way round. So at least one of the two sees the other.
func (s *Server) guestsMayGoDown(now time.Time) error {
	v, f, err := s.look()
	if err != nil {
		return &Denied{"group", err.Error()}
	}
	if r := hyper.Before(f, v, now); len(r) > 0 {
		return &Denied{r[0].Code, joined(hyper.Texts(r))}
	}
	l, err := hyper.LoadList(s.hypervisor().ListFile)
	if err == nil {
		err = l.Covers(f, v, now)
	}
	if err != nil {
		return &Denied{hyper.Saved, err.Error()}
	}
	names := v.Names(f)
	for _, g := range names {
		rec, held, err := s.leases.OnInstance(s.cfg.Host, g)
		switch {
		case err != nil:
			return &Denied{hyper.Unknown, err.Error()}
		case !held || rec.Owner != s.cfg.Host || rec.Purpose != hyper.Purpose || rec.ExpiresAt.Before(now):
			return &Denied{hyper.Guests, fmt.Sprintf("the Warden does not hold guest %s for the restart", g)}
		}
	}
	hosts := append(names, v.BrokerHosts(f)...)
	slices.Sort(hosts)
	for _, h := range slices.Compact(hosts) {
		if rec, held, err := s.leases.OnHost(h); err != nil {
			return &Denied{hyper.Unknown, err.Error()}
		} else if held {
			return &Denied{hyper.Guests, fmt.Sprintf("somebody works on %s: %s", h, rec.Purpose)}
		}
	}
	return nil
}

func joined(l []string) string {
	const most = 4
	out := ""
	for i, t := range l {
		if i == most {
			return fmt.Sprintf("%s; and %d more", out, len(l)-most)
		}
		if i > 0 {
			out += "; "
		}
		out += t
	}
	return out
}

// noHypervisorGoesDown is the other half for the hosts of a group elsewhere, that is those with a broker: such a host must
// not go down together with a hypervisor that has another broker. That broker can be a guest without a node, so this asks
// for each hypervisor that restarts itself. Each side writes its own record before it reads the one of the other.
func (s *Server) noHypervisorGoesDown(beats []protocol.Heartbeat) error {
	for _, b := range beats {
		if b.Machine == nil || b.Host == s.cfg.Host {
			continue
		}
		rec, held, err := s.leases.OnHost(b.Host)
		switch {
		case err != nil:
			return &Denied{"group", err.Error()}
		case held && strings.HasSuffix(rec.Purpose, " op="+OpRestartHost):
			return &Denied{"group", fmt.Sprintf("the hypervisor %s restarts", b.Host)}
		}
	}
	return nil
}

// SetFacts replaces what the executor reads about its host (used in tests).
func (s *Server) SetFacts(r hyper.Reader) { s.facts = r }
