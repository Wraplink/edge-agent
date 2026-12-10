package gamingprobe

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSAnswers(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			question := q.Questions[0]
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true, RecursionDesired: q.RecursionDesired},
				Questions: q.Questions,
			}
			if question.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 10},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
				}}
			}
			if question.Type == dnsmessage.TypeAAAA {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 10},
					Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()},
				}}
			}
			if data, err := reply.Pack(); err == nil {
				_, _ = conn.WriteTo(data, addr)
			}
		}
	}()
	defer func() {
		_ = conn.Close()
		<-done
	}()
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		name string
		want []netip.Addr
		ok   bool
	}{
		{"dual stack", []netip.Addr{v4, v6}, true},
		{"unexpected IPv6", []netip.Addr{v4}, false},
		{"wrong IPv4", []netip.Addr{netip.MustParseAddr("192.0.2.2"), v6}, false},
		{"missing address", []netip.Addr{v4, v6, netip.MustParseAddr("192.0.2.3")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDNS(context.Background(), conn.LocalAddr().String(), "probe.example.test", tc.want, 2*time.Second)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
