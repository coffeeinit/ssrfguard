# ssrfguard

A small Go library that provides a [`net.Dialer.Control`](https://pkg.go.dev/net#Dialer) callback to block connections to private and reserved IP ranges (SSRF protection).

It fires **after DNS resolution but before the TCP handshake**, which also prevents DNS-rebinding attacks.

## Install

```
go get github.com/abhinavxd/ssrfguard
```

## Usage

```go
guard := ssrfguard.New() // no allowlist — block all reserved ranges

client := &http.Client{
    Transport: &http.Transport{
        DialContext: (&net.Dialer{
            Control: guard.Control,
        }).DialContext,
    },
}
```

To allow specific internal CIDRs:

```go
guard := ssrfguard.New(
    netip.MustParsePrefix("10.0.0.0/8"),
)
```

## License

MIT
