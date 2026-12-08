package sniproxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestBlockListFreshnessAndReplacement(t *testing.T) {
	p := &Proxy{GamingResolve: func(context.Context, string) (string, error) {
		t.Fatal("unexpected origin lookup")
		return "", nil
	}}
	blocked := func(name string) bool {
		p.mu.RLock()
		defer p.mu.RUnlock()
		return p.blockedLocked(name)
	}
	if !blocked("allowed.example") {
		t.Fatal("missing snapshot must deny gaming traffic")
	}
	p.ReplaceBlockList([]string{" BLOCKED.EXAMPLE. "})
	for _, name := range []string{"blocked.example", "API.Blocked.Example.", "deep.api.blocked.example"} {
		if !blocked(name) {
			t.Errorf("expected blocked: %s", name)
		}
	}
	for _, name := range []string{"notblocked.example", "blocked.example.net", "allowed.example"} {
		if blocked(name) {
			t.Errorf("unexpected block: %s", name)
		}
	}
	p.ReplaceBlockList([]string{})
	if blocked("blocked.example") {
		t.Fatal("explicit empty snapshot must clear old restrictions")
	}
	p.mu.Lock()
	p.blockListExpires = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if !blocked("allowed.example") {
		t.Fatal("expired snapshot must deny gaming traffic")
	}
	p.ReplaceBlockList([]string{})
	if blocked("allowed.example") {
		t.Fatal("fresh snapshot must restore access")
	}
}

func TestBlockListRevokesMatchingSessions(t *testing.T) {
	blocked, blockedPeer := net.Pipe()
	defer blocked.Close()
	defer blockedPeer.Close()
	allowed, allowedPeer := net.Pipe()
	defer allowed.Close()
	defer allowedPeer.Close()
	p := &Proxy{sessions: map[string]map[net.Conn]struct{}{
		"api.blocked.example": {blocked: {}},
		"allowed.example":     {allowed: {}},
	}}
	p.ReplaceBlockList([]string{"blocked.example"})
	if err := blockedPeer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := blockedPeer.Write([]byte("x")); err != io.ErrClosedPipe {
		t.Fatalf("expected closed blocked session, got %v", err)
	}
	if err := allowedPeer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := allowed.Read(b[:])
		done <- err
	}()
	if _, err := allowedPeer.Write([]byte("x")); err != nil {
		t.Fatalf("allowed session closed: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
