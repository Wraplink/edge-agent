package sniproxy

import (
	"testing"
	"time"

	"github.com/wraplink/edge-agent/internal/client"
)

func TestAuthorizerFailClosedAndRevocation(t *testing.T) {
	var a Authorizer
	if a.Allowed("203.0.113.10") {
		t.Fatal("zero-value authorizer must deny")
	}
	ip := "203.0.113.10"
	if err := a.Replace(true, []client.AccessGrant{{ClientIP: ip, ExpiresAt: time.Now().Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	if !a.Allowed(ip) {
		t.Fatal("valid entitlement must allow client")
	}
	if a.Allowed("203.0.113.11") {
		t.Fatal("unlisted client must be denied")
	}
	if err := a.Replace(true, nil); err != nil {
		t.Fatal(err)
	}
	if a.Allowed(ip) {
		t.Fatal("empty snapshot must revoke client")
	}
}

func TestAuthorizerRejectsExpiredAndDisabledGrants(t *testing.T) {
	var a Authorizer
	ip := "203.0.113.10"
	if err := a.Replace(true, []client.AccessGrant{{ClientIP: ip, ExpiresAt: time.Now().Add(-time.Second)}}); err != nil {
		t.Fatal(err)
	}
	if a.Allowed(ip) {
		t.Fatal("expired grant must be denied")
	}
	if err := a.Replace(false, []client.AccessGrant{{ClientIP: ip, ExpiresAt: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	if a.Allowed(ip) {
		t.Fatal("unenforced snapshot must deny")
	}
	if err := a.Replace(true, []client.AccessGrant{{ClientIP: "invalid", ExpiresAt: time.Now().Add(time.Hour)}}); err == nil {
		t.Fatal("invalid IPv4 must fail")
	}
}

func TestAuthorizerVersionAdvancesOnReplacement(t *testing.T) {
	var a Authorizer
	initial := a.Version()
	if err := a.Replace(true, []client.AccessGrant{{
		ClientIP:  "203.0.113.10",
		ExpiresAt: time.Now().Add(time.Minute),
	}}); err != nil {
		t.Fatal(err)
	}
	if a.Version() <= initial {
		t.Fatal("snapshot replacement must advance generation")
	}
	previous := a.Version()
	if err := a.Replace(true, nil); err != nil {
		t.Fatal(err)
	}
	if a.Version() <= previous {
		t.Fatal("revocation snapshot must advance generation")
	}
}

func TestGamingAuthorization(t *testing.T) {
	const ip = "203.0.113.10"
	now := time.Now()
	grant := func(mode string, expiry time.Time) client.AccessGrant {
		return client.AccessGrant{ClientIP: ip, ConnectionMode: mode, ExpiresAt: expiry}
	}
	active := now.Add(time.Hour)
	for _, tc := range []struct {
		name     string
		enforced bool
		grants   []client.AccessGrant
		want     bool
	}{
		{"gaming", true, []client.AccessGrant{grant("gaming", active)}, true},
		{"developer", true, []client.AccessGrant{grant("developer", active)}, false},
		{"missing", true, []client.AccessGrant{grant("", active)}, false},
		{"unknown", true, []client.AccessGrant{grant("unknown", active)}, false},
		{"expired", true, []client.AccessGrant{grant("gaming", now.Add(-time.Hour))}, false},
		{"disabled", false, []client.AccessGrant{grant("gaming", active)}, false},
		{"conflict", true, []client.AccessGrant{grant("gaming", active), grant("developer", active)}, false},
		{"reverse conflict", true, []client.AccessGrant{grant("developer", active), grant("gaming", active)}, false},
		{"revoked", true, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a Authorizer
			if err := a.Replace(true, []client.AccessGrant{grant("gaming", active)}); err != nil {
				t.Fatal(err)
			}
			if !a.GamingAllowed(ip) {
				t.Fatal("initial gaming grant must be authorized")
			}
			if err := a.Replace(tc.enforced, tc.grants); err != nil {
				t.Fatal(err)
			}
			if got := a.GamingAllowed(ip); got != tc.want {
				t.Fatalf("GamingAllowed = %t, want %t", got, tc.want)
			}
			if a.GamingAllowed("203.0.113.11") || a.GamingAllowed("invalid") {
				t.Fatal("unlisted or invalid client must be denied")
			}
		})
	}
}
