package executor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

// Reasons of a denial that a caller handles in its own way.
const (
	DeniedPaused    = "paused"
	DeniedBudget    = "budget"
	DeniedLease     = "lease"     // somebody else works on the host
	DeniedUnsettled = "unsettled" // earlier work has not come to an end
)

// Denied means that the executor refused and that nothing has happened.
type Denied struct{ Reason, Detail string }

func (d *Denied) Error() string { return fmt.Sprintf("executor refused (%s): %s", d.Reason, d.Detail) }

// ErrNoAnswer means that nobody knows whether anything has happened. The journal of the executor does.
var ErrNoAnswer = errors.New("no answer from the executor")

// Caller sends a request to the executor of this host. *Client is one.
type Caller interface {
	Call(ctx context.Context, req Request) (Response, error)
}

// Hands is how a role without rights changes its host.
type Hands struct {
	Host string
	Caller
	Hypervisor bool // it may take longer to go down
}

// Restart asks for a restart of unit. afterRepair is for the one restart that belongs to a repair session.
func (h Hands) Restart(ctx context.Context, unit, incident string, afterRepair bool) error {
	return h.do(ctx, Request{IncidentID: incident, Operation: OpRestartUnit, ResourceID: "host:" + h.Host + "/unit:" + unit,
		Params: Params{Unit: unit, AfterRepair: afterRepair}})
}

// Reload asks for a graceful reload of unit.
func (h Hands) Reload(ctx context.Context, unit, incident string) error {
	return h.do(ctx, Request{IncidentID: incident, Operation: OpReloadUnit, ResourceID: "host:" + h.Host + "/unit:" + unit,
		Params: Params{Unit: unit}})
}

// ApplyFile asks for content at local. The unit that is restarted with it comes from the policy of the executor.
func (h Hands) ApplyFile(ctx context.Context, local string, content []byte, approval *envelope.FileApproval) error {
	sum := sha256.Sum256(content)
	return h.do(ctx, Request{IncidentID: protocol.NewIncidentID(), Operation: OpApplyManagedFile, ResourceID: "host:" + h.Host + "/file:" + local,
		Params: Params{LocalPath: local, ContentB64: base64.StdEncoding.EncodeToString(content), ExpectedSHA256: hex.EncodeToString(sum[:]), ApprovalBundle: approval}})
}

// Update asks for the updates of the host and waits for the end, which can take long.
func (h Hands) Update(ctx context.Context) error {
	return h.within(ctx, updateTimeout, Request{IncidentID: protocol.NewIncidentID(), Operation: OpUpdatePackages, ResourceID: "host:" + h.Host + "/packages:all"})
}

// RestartHost asks for a restart of the host. If all goes well, nobody is left to read the answer.
func (h Hands) RestartHost(ctx context.Context) error {
	return h.within(ctx, downTime(h.Hypervisor), Request{IncidentID: protocol.NewIncidentID(), Operation: OpRestartHost, ResourceID: "host:" + h.Host + "/host:restart"})
}

// CleanEphemeral asks execd to free regenerated disk caches (journal, package cache, dangling docker layers, old /tmp).
func (h Hands) CleanEphemeral(ctx context.Context) error {
	return h.do(ctx, Request{IncidentID: protocol.NewIncidentID(), Operation: OpCleanEphemeral, ResourceID: "host:" + h.Host + "/disk:ephemeral"})
}

func (h Hands) do(ctx context.Context, req Request) error { return h.within(ctx, maxTimeout, req) }

func (h Hands) within(ctx context.Context, most time.Duration, req Request) error {
	if h.Caller == nil {
		return fmt.Errorf("%w: none is set up", ErrNoAnswer)
	}
	req.SchemaVersion, req.ActionID, req.DeadlineMS = SchemaVersion, protocol.NewIncidentID(), int(most/time.Millisecond)
	ctx, cancel := context.WithTimeout(ctx, most+2*answerTime) // the executor gives up first
	defer cancel()
	resp, err := h.Call(ctx, req)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrNoAnswer, err)
	case resp.Status == "ok" && resp.Allowed:
		return nil
	case resp.Status == "denied" && !resp.Allowed:
		return &Denied{resp.Reason, resp.Detail}
	case resp.Status == "failed":
		return fmt.Errorf("%s failed: %s", req.Operation, resp.Detail)
	}
	return fmt.Errorf("%w: status %q", ErrNoAnswer, resp.Status)
}
