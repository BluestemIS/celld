package brain

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/executor"
)

// The session runs in a service of its own (rhizod ai), as a user that has the key of the model provider and nothing
// else: no certificate of the mesh, no signing key, no way to the executor. The node sends an incident over a socket and
// gets the suggestion back. Closing the connection ends the session.

// DefaultSocket is where the service listens. The path is not in the directory of the executor, which it may not enter.
const DefaultSocket = "/run/rhizod-ai/session.sock"

// maxMessage is enough for the evidence and the managed files of a unit.
const maxMessage = 4 << 20

type answer struct {
	Result    Result
	Error     string
	Uncounted bool // the service cannot count its sessions
}

// remote has the service on cfg.Socket do the investigation.
func (r *Runner) remote(ctx context.Context, inc Incident) (Result, error) {
	// Two stages, and some time for the service to give up first.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(2*r.cfg.TimeoutSec+60)*time.Second)
	defer cancel()
	data, err := json.Marshal(inc)
	if err != nil {
		return Result{}, err
	}
	if len(data) >= maxMessage {
		return Result{}, fmt.Errorf("the incident is too large for a session (%d bytes)", len(data))
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", r.cfg.Socket)
	if err != nil {
		return Result{}, fmt.Errorf("AI service: %w", err)
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if _, err = conn.Write(append(data, '\n')); err != nil {
		return Result{}, fmt.Errorf("AI service: %w", err)
	}
	var a answer
	if err = json.NewDecoder(io.LimitReader(conn, maxMessage)).Decode(&a); err != nil {
		if ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		return Result{}, fmt.Errorf("AI service: %w", err)
	}
	if a.Uncounted {
		return Result{}, fmt.Errorf("AI service: %w: %s", budget.ErrUncounted, strings.TrimPrefix(a.Error, budget.ErrUncounted.Error()+": "))
	}
	if a.Error != "" {
		return Result{}, errors.New(a.Error)
	}
	return a.Result, nil
}

// Service runs sessions for the users in allowed, one at a time.
type Service struct {
	Runner  *Runner
	Allowed []uint32
	mu      sync.Mutex
}

// Serve answers on socket until ctx ends.
func (s *Service) Serve(ctx context.Context, socket string) error {
	ln, err := executor.Listen(socket)
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	defer ln.Close()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			a := answer{}
			res, err := s.handle(ctx, conn)
			if a.Result = res; err != nil {
				log.Printf("rhizod ai: %v", err)
				a = answer{Error: err.Error(), Uncounted: errors.Is(err, budget.ErrUncounted)}
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_ = json.NewEncoder(conn).Encode(a)
		}()
	}
}

func (s *Service) handle(ctx context.Context, conn *net.UnixConn) (Result, error) {
	peer, err := executor.Peer(conn)
	if err != nil {
		return Result{}, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	in := bufio.NewReader(io.LimitReader(conn, maxMessage))
	line, err := in.ReadBytes('\n')
	if err != nil {
		return Result{}, fmt.Errorf("no complete request: %w", err)
	}
	// Only now, so that the caller has sent all and gets to read the answer.
	if !slices.Contains(s.Allowed, peer.UID) {
		return Result{}, fmt.Errorf("user %d may not start a session", peer.UID)
	}
	var inc Incident
	if err = json.Unmarshal(line, &inc); err != nil {
		return Result{}, fmt.Errorf("request: %w", err)
	}
	if !s.mu.TryLock() { // sessions share the settings of Pi
		return Result{}, errors.New("another session is running")
	}
	defer s.mu.Unlock()
	_ = conn.SetReadDeadline(time.Time{})
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() { // the caller sends nothing more, so this returns when it hangs up
		_, _ = in.ReadByte()
		cancel(errors.New("the caller has ended the session"))
	}()
	res, err := s.Runner.Investigate(ctx, inc)
	if err == nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	return res, err
}
