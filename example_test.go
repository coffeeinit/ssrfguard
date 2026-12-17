package ssrfguard_test

import (
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/abhinavxd/ssrfguard"
)

func Example() {
	guard := ssrfguard.New() // no allowlist — block all reserved ranges

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   guard.Control,
			}).DialContext,
		},
	}

	// Public addresses work fine.
	_, err := client.Get("https://example.com")
	fmt.Println("example.com:", err)

	// Requests to private/reserved IPs are blocked before any TCP connection.
	_, err = client.Get("http://127.0.0.1:8080/admin")
	fmt.Println("127.0.0.1:", err)
}
