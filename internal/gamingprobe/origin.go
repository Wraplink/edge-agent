package gamingprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// OriginDNS verifies a controlled A or AAAA answer from one native HTTPS resolver.
func OriginDNS(ctx context.Context, endpoint, token, domain string, expected netip.Addr, timeout time.Duration) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() != "9092" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || len(token) < 32 || !expected.IsValid() || expected.Zone() != "" || timeout <= 0 {
		return fmt.Errorf("invalid origin probe configuration")
	}
	return checkOriginDNS(ctx, endpoint, token, domain, expected, timeout, nil)
}

func checkOriginDNS(ctx context.Context, endpoint, token, domain string, expected netip.Addr, timeout time.Duration, transport http.RoundTripper) error {
	name, err := dnsmessage.NewName(strings.TrimSuffix(domain, ".") + ".")
	if err != nil {
		return err
	}
	expected = expected.Unmap()
	qtype := dnsmessage.TypeAAAA
	if expected.Is4() {
		qtype = dnsmessage.TypeA
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	wire, err := q.Pack()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/api/v1/dns/resolve", bytes.NewReader(wire))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/dns-message")
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("origin HTTPS request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("origin returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(data) > 65536 {
		return fmt.Errorf("invalid origin response size")
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(data); err != nil {
		return fmt.Errorf("invalid origin DNS response")
	}
	if !reply.Response || reply.Truncated || reply.ID != q.ID || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Questions) != 1 || reply.Questions[0] != q.Questions[0] {
		return fmt.Errorf("origin DNS response mismatch")
	}
	found := false
	for _, answer := range reply.Answers {
		if answer.Header.Name != name || answer.Header.Class != dnsmessage.ClassINET {
			continue
		}
		var ip netip.Addr
		switch a := answer.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(a.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(a.AAAA)
		default:
			continue
		}
		if ip != expected {
			return fmt.Errorf("unexpected origin DNS address")
		}
		found = true
	}
	if !found {
		return fmt.Errorf("missing expected origin DNS address")
	}
	return nil
}
