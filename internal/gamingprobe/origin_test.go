package gamingprobe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestOriginDNS(t *testing.T) {
	token := strings.Repeat("x", 32)
	for _, scenario := range []string{"success", "wrong address", "wrong ID", "SERVFAIL", "unauthorized", "redirect", "malformed"} {
		t.Run(scenario, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/dns/resolve" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Content-Type") != "application/dns-message" {
					http.Error(w, "bad request", 400)
					return
				}
				switch scenario {
				case "unauthorized":
					w.WriteHeader(401)
					return
				case "redirect":
					http.Redirect(w, r, "/other", 302)
					return
				case "malformed":
					_, _ = w.Write([]byte("invalid"))
					return
				}
				data, err := io.ReadAll(r.Body)
				var q dnsmessage.Message
				if err != nil || q.Unpack(data) != nil || len(q.Questions) != 1 {
					http.Error(w, "invalid query", 400)
					return
				}
				reply := dnsmessage.Message{
					Header:    dnsmessage.Header{ID: q.ID, Response: true},
					Questions: q.Questions,
				}
				ip := [4]byte{192, 0, 2, 1}
				switch scenario {
				case "wrong address":
					ip[3] = 2
				case "wrong ID":
					reply.ID++
				case "SERVFAIL":
					reply.RCode = dnsmessage.RCodeServerFailure
				}
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
					Body:   &dnsmessage.AResource{A: ip},
				}}
				wire, err := reply.Pack()
				if err != nil {
					http.Error(w, "pack failed", 500)
					return
				}
				_, _ = w.Write(wire)
			}))
			defer server.Close()
			err := checkOriginDNS(context.Background(), server.URL, token, "probe.example.test", netip.MustParseAddr("192.0.2.1"), 2*time.Second, server.Client().Transport)
			if (err == nil) != (scenario == "success") {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
