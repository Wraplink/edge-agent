package gamingprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPSOrigin(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" {
			http.Error(w, "wrong host", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("wraplink-health"))
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	trusted := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	for _, tc := range []struct {
		name   string
		domain string
		body   string
		config *tls.Config
		ok     bool
	}{
		{"valid origin", "example.com", "wraplink-health", trusted, true},
		{"wrong body", "example.com", "wrong", trusted, false},
		{"wrong hostname", "wrong.example", "wraplink-health", trusted, false},
		{"untrusted certificate", "example.com", "wraplink-health", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkHTTPS(context.Background(), server.Listener.Addr().String(), tc.domain, tc.body, time.Second, tc.config)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestHTTPSRejectsRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if err := checkHTTPS(context.Background(), server.Listener.Addr().String(), "example.com", "ok", time.Second, config); err == nil {
		t.Fatal("redirect must not count as a successful probe")
	}
}
