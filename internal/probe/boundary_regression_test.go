package probe

import (
	"net/url"
	"testing"
)

func TestWindowsProxyOverrideLocalDoesNotBypassPublicIPv6(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if isBypassedByWindowsProxyOverride(mustURL("https://[2607:f8b0:4005:80b::200e]/"), "<local>") {
		t.Fatalf("<local> must not bypass public IPv6 literal addresses")
	}
	if !isBypassedByWindowsProxyOverride(mustURL("http://[::1]:4401/"), "<local>") {
		t.Fatalf("<local> must still bypass IPv6 loopback [::1]")
	}
	if !isBypassedByWindowsProxyOverride(mustURL("http://intranet/"), "<local>") {
		t.Fatalf("<local> must still bypass dotless hostnames")
	}
	if !isBypassedByWindowsProxyOverride(mustURL("http://127.0.0.1:4401/"), "<local>") {
		t.Fatalf("<local> must still bypass IPv4 loopback")
	}
}
