//go:build linux

package dataplane

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/protection"
)

// Run alone in an isolated network namespace. The listener and both clients
// are on loopback. Only the Gaming client's lease tuple should be denied.
func TestKernelContentMode(t *testing.T) {
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" {
		t.Skip("requires isolated network namespace")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.WriteHeader(204)
			return
		}
		fmt.Fprint(w, `{"schema":1,"generation":1,"settings":{"enabled":true,"modes":{"gaming":{"deny":["blocked.test"]}}}}`)
	}))
	defer srv.Close()
	t.Setenv("WRAPLINK_CONTENT_SYNC", "true")
	t.Setenv("WRAPLINK_CONTENT_URL", srv.URL)
	t.Setenv("WRAPLINK_CONTENT_DIR", t.TempDir())
	if err := protection.Start(t.Context(), "agent", "lab", srv.URL, "fixture"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && protection.Current().Version() == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if protection.Current().Version() != 1 {
		t.Fatal("policy missing")
	}
	n, err := NewNFT(true)
	if err != nil {
		t.Fatal(err)
	}
	grants := []client.AccessGrant{{ClientIP: "127.0.0.2", ConnectionMode: "gaming", ExpiresAt: time.Now().Add(time.Minute)}, {ClientIP: "127.0.0.4", ConnectionMode: "developer", ExpiresAt: time.Now().Add(time.Minute)}}
	if err = n.ReplaceAllowedSources(t.Context(), true, grants); err != nil {
		t.Fatal(err)
	}
	lease := client.Lease{ID: "content-test", Domain: "blocked.test", Address: "127.0.0.3", DestinationIP: "127.0.0.1", Protocol: "tcp_udp"}
	if err = n.AddRoute(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	defer n.RemoveRoute(t.Context(), lease)
	if err = n.refreshContent(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(lease.DestinationIP)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, g := range grants {
		d := net.Dialer{Timeout: 500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(g.ClientIP)}}
		c, e := d.Dial("tcp4", net.JoinHostPort(lease.Address, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)))
		if c != nil {
			c.Close()
		}
		if (e == nil) != (g.ConnectionMode == "developer") {
			t.Fatalf("mode %s: %v", g.ConnectionMode, e)
		}
	}
}
