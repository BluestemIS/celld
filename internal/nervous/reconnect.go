package nervous

import (
	"crypto/tls"
	"errors"
	"log"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
)

// A lost broker is tried again soon. One that has refused this client gets more time, because each attempt is a line in
// its log. Only tests change these.
var ReconnectWait, RefusedWait = 2 * time.Second, 30 * time.Second

// retry remembers whether a broker has refused the client.
type retry struct {
	lost, refusedFor time.Duration // the waits

	refused  atomic.Bool // since the last wait
	reported atomic.Bool // the refusal is in the log
}

// KeepTrying gives the options of a connection that never gives up. up is called when it works again, and down when it
// is lost or closed, with the cause if there is one.
func KeepTrying(cfg *tls.Config, name string, up func(), down func(error)) []nats.Option {
	r := &retry{lost: ReconnectWait, refusedFor: RefusedWait}
	return []nats.Option{
		nats.Secure(cfg),
		nats.Name(name),
		nats.Timeout(5 * time.Second),
		nats.MaxReconnects(-1),
		nats.IgnoreAuthErrorAbort(), // or a second refusal by the same broker ends the connection for good
		nats.CustomReconnectDelay(r.delay),
		nats.ErrorHandler(r.onError),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) { down(err) }),
		nats.ClosedHandler(func(*nats.Conn) { down(nil) }),
		nats.ReconnectHandler(func(*nats.Conn) {
			r.refused.Store(false)
			if r.reported.Swap(false) {
				log.Printf("rhizod nats: the broker accepts this client again")
			}
			up()
		}),
	}
}

func (r *retry) delay(int) time.Duration {
	wait := r.lost
	if r.refused.Swap(false) {
		wait = r.refusedFor
	}
	return wait + rand.N(time.Second)
}

// isRefusal is true if a broker does not accept the certificate or the identity in it.
func isRefusal(err error) bool {
	var tlsErr *net.OpError
	return errors.As(err, &tlsErr) && tlsErr.Op == "remote error" || errors.Is(err, nats.ErrAuthorization) ||
		errors.Is(err, nats.ErrAuthExpired) || errors.Is(err, nats.ErrAuthRevoked) || errors.Is(err, nats.ErrAccountAuthExpired)
}

// onError logs what the brokers report. A refused connection is logged once until it works again.
func (r *retry) onError(_ *nats.Conn, sub *nats.Subscription, err error) {
	if isRefusal(err) {
		r.refused.Store(true)
		if !r.reported.Swap(true) {
			log.Printf("rhizod nats: the broker refuses this client, trying again every %s: %v", r.refusedFor, err)
		}
		return
	}
	if sub != nil {
		log.Printf("rhizod nats: %v on %q", err, sub.Subject)
		return
	}
	log.Printf("rhizod nats: %v", err)
}
