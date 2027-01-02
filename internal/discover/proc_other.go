//go:build !linux

package discover

import "context"

// FallbackScanner provides minimal interface-address discovery on non-Linux hosts (e.g. FreeBSD).
type FallbackScanner struct {
	AddrsFn func() ([]string, error)
}

// NewScanner returns the platform fallback scanner.
func NewScanner() Scanner {
	return &FallbackScanner{AddrsFn: localAddresses}
}

func (s *FallbackScanner) Scan(ctx context.Context) (RawScan, error) {
	if err := ctx.Err(); err != nil {
		return RawScan{}, err
	}
	addrsFn := s.AddrsFn
	if addrsFn == nil {
		addrsFn = localAddresses
	}
	addrs, _ := addrsFn()
	return RawScan{Addresses: addrs}, nil
}
