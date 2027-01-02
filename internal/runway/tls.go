package runway

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

const tlsProbeTimeout = 3 * time.Second

// probeTLSCert performs a strictly read-only TLS handshake to inspect the peer leaf certificate expiry.
func probeTLSCert(ctx context.Context, endpoint string, now time.Time) CertStatus {
	st := CertStatus{
		Endpoint:  endpoint,
		CheckedAt: now.UTC(),
	}
	dialer := &net.Dialer{Timeout: tlsProbeTimeout}
	dctx, cancel := context.WithTimeout(ctx, tlsProbeTimeout)
	defer cancel()
	conn, err := dialer.DialContext(dctx, "tcp", endpoint)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(tlsProbeTimeout))
	host, _, _ := net.SplitHostPort(endpoint)
	tc := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, // read-only expiry probe against local endpoints
		ServerName:         host,
	})
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		st.Error = err.Error()
		return st
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		st.Error = "no peer certificates presented"
		return st
	}
	st.NotAfter = certs[0].NotAfter.UTC()
	st.DaysLeft = st.NotAfter.Sub(now.UTC()).Hours() / 24.0
	return st
}
