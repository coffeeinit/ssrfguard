package ssrfguard_test

import (
	"net/netip"
	"testing"

	"github.com/abhinavxd/ssrfguard"
)

func TestGuardControl(t *testing.T) {
	tests := []struct {
		name    string
		allowed []netip.Prefix
		addr    string // host:port format as passed by net.Dialer
		blocked bool
	}{
		// Reserved IPv4 — should be blocked.
		{"loopback", nil, "127.0.0.1:80", true},
		{"private 10.x", nil, "10.1.2.3:443", true},
		{"private 192.168.x", nil, "192.168.1.1:80", true},
		{"private 172.16.x", nil, "172.16.0.1:80", true},
		{"link-local", nil, "169.254.0.1:80", true},
		{"CGNAT", nil, "100.64.1.1:80", true},

		// Reserved IPv6 — should be blocked.
		{"ipv6 loopback", nil, "[::1]:80", true},
		{"ipv6 unique local", nil, "[fc00::1]:80", true},
		{"ipv6 link-local", nil, "[fe80::1]:80", true},
		{"ipv6 teredo 2001::", nil, "[2001::1]:80", true},
		{"ipv6 6to4", nil, "[2002::1]:80", true},
		{"ipv6 documentation", nil, "[3fff::1]:80", true},
		{"ipv6 SRv6", nil, "[5f00::1]:80", true},
		{"ipv6 NAT64", nil, "[64:ff9b::1]:80", true},
		{"ipv6 NAT64 local", nil, "[64:ff9b:1::1]:80", true},
		{"ipv6 dummy", nil, "[100:0:0:1::1]:80", true},

		// IPv6 zone IDs — must not bypass the guard.
		{"ipv6 loopback zone", nil, "[::1%25lo]:80", true},
		{"ipv6 link-local zone", nil, "[fe80::1%25eth0]:80", true},
		{"ipv6 unique-local zone", nil, "[fc00::1%25eth0]:80", true},

		// Public IPs — should be allowed.
		{"public 8.8.8.8", nil, "8.8.8.8:443", false},
		{"public 1.1.1.1", nil, "1.1.1.1:80", false},

		// Allowlisted CIDR — overrides deny list.
		{
			"allowlisted 10.x",
			[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			"10.1.2.3:80",
			false,
		},
		{
			"allowlist does not cover 192.168.x",
			[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			"192.168.1.1:80",
			true,
		},

		// IPv4-mapped IPv6 — Unmap() should apply allowlist correctly.
		{
			"mapped v6 with allowlist",
			[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			"[::ffff:10.0.0.1]:80",
			false,
		},
		{
			"mapped v6 without allowlist",
			nil,
			"[::ffff:10.0.0.1]:80",
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			guard := ssrfguard.New(tt.allowed...)
			err := guard.Control("tcp", tt.addr, nil)
			if tt.blocked && err == nil {
				t.Fatalf("expected connection to %s to be blocked, but it was allowed", tt.addr)
			}
			if !tt.blocked && err != nil {
				t.Fatalf("expected connection to %s to be allowed, but got: %v", tt.addr, err)
			}
		})
	}
}

func TestReservedRangesReturnsCopy(t *testing.T) {
	a := ssrfguard.ReservedRanges()
	b := ssrfguard.ReservedRanges()
	if len(a) == 0 {
		t.Fatal("ReservedRanges() returned empty slice")
	}
	// Mutating the returned slice must not affect future calls.
	a[0] = netip.MustParsePrefix("8.8.8.0/24")
	if b[0] == a[0] {
		t.Fatal("ReservedRanges() did not return a copy")
	}
}
