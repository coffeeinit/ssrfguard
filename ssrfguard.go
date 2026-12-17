// Package ssrfguard provides a net.Dialer.Control callback that blocks
// connections to private and reserved IP ranges (SSRF protection).
//
// It fires after DNS resolution but before the TCP handshake, which also
// prevents DNS-rebinding attacks.
package ssrfguard

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// reservedRanges contains all private, reserved, and special-purpose IP ranges
// that should be blocked for outbound requests.
var reservedRanges = func() []netip.Prefix {
	cidrs := []string{
		// IPv4 reserved ranges.
		"0.0.0.0/8",       // "This network" (RFC 791)
		"10.0.0.0/8",      // Private (RFC 1918)
		"100.64.0.0/10",   // Shared/CGNAT (RFC 6598)
		"127.0.0.0/8",     // Loopback (RFC 1122)
		"169.254.0.0/16",  // Link-local (RFC 3927)
		"172.16.0.0/12",   // Private (RFC 1918)
		"192.0.0.0/24",    // IETF Protocol Assignments (RFC 6890)
		"192.0.2.0/24",    // TEST-NET-1 (RFC 5737)
		"192.88.99.0/24",  // 6to4 Relay (RFC 7526)
		"192.168.0.0/16",  // Private (RFC 1918)
		"198.18.0.0/15",   // Benchmarking (RFC 2544)
		"198.51.100.0/24", // TEST-NET-2 (RFC 5737)
		"203.0.113.0/24",  // TEST-NET-3 (RFC 5737)
		"224.0.0.0/4",     // Multicast (RFC 5771)
		"240.0.0.0/4",     // Reserved (RFC 1112)

		// IPv6 reserved ranges.
		"::/128",           // Unspecified (RFC 4291)
		"::1/128",          // Loopback (RFC 4291)
		"64:ff9b::/96",     // NAT64 (RFC 6052)
		"64:ff9b:1::/48",   // NAT64 local-use (RFC 8215)
		"100::/64",         // Discard-Only (RFC 6666)
		"100:0:0:1::/64",   // Dummy IPv6 Prefix (RFC 9780)
		"2001::/23",        // IETF Protocol Assignments, includes Teredo (RFC 2928)
		"2001:db8::/32",    // Documentation (RFC 3849)
		"2002::/16",        // 6to4 (RFC 3056)
		"3fff::/20",        // Documentation (RFC 9637)
		"5f00::/16",        // Segment Routing SRv6 SIDs (RFC 9602)
		"fc00::/7",         // Unique local (RFC 4193)
		"fe80::/10",        // Link-local (RFC 4291)
		"ff00::/8",         // Multicast (RFC 4291)
	}
	prefixes := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		prefixes[i] = netip.MustParsePrefix(c)
	}
	return prefixes
}()

// ReservedRanges returns a copy of the built-in reserved IP ranges that the
// guard blocks by default. The returned slice is a copy callers may inspect
// it freely without affecting the guard's behaviour.
func ReservedRanges() []netip.Prefix {
	out := make([]netip.Prefix, len(reservedRanges))
	copy(out, reservedRanges)
	return out
}

// Guard blocks connections to private/reserved IP addresses unless explicitly
// allowed. Use [New] to create one, then assign [Guard.Control] to a
// [net.Dialer].
type Guard struct {
	allowed []netip.Prefix
}

// New creates a Guard with the given allowlist prefixes. Addresses that fall
// within any of the allowed prefixes are permitted even if they belong to a
// reserved range.
func New(allowed ...netip.Prefix) *Guard {
	return &Guard{allowed: allowed}
}

// Control is a [net.Dialer.Control] callback that blocks connections to
// reserved IP addresses. It fires after DNS resolution but before the TCP
// handshake, preventing DNS-rebinding attacks.
func (g *Guard) Control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("ssrf: invalid address %q: %w", address, err)
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("ssrf: invalid IP %q: %w", host, err)
	}

	// Strip IPv6 zone IDs and unmap IPv4-in-IPv6 so that checks work uniformly.
	addr = addr.WithZone("").Unmap()

	// Allowlist takes precedence over deny list.
	for _, prefix := range g.allowed {
		if prefix.Contains(addr) {
			return nil
		}
	}

	// Block reserved/private ranges.
	for _, prefix := range reservedRanges {
		if prefix.Contains(addr) {
			return fmt.Errorf("ssrf: connection to reserved address %s is blocked", addr)
		}
	}

	return nil
}
