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
	if err := blockedPeer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	p.ReplaceBlockList([]string{"blocked.example"})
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

func TestGamingPolicyTransitions(t *testing.T) {
	p := &Proxy{}
	p.ReplaceBlockList([]string{})
	if p.dynamicAllowedLocked("open.example") {
		t.Fatal("legacy policy allowed dynamic access")
	}
	p.ReplacePolicy([]string{}, map[string]string{"fixed.example": "specific_ip", "*.game.example": "normal"}, true)
	if !p.dynamicAllowedLocked("open.example") || p.dynamicAllowedLocked("x.fixed.example") || p.dynamicAllowedLocked("x.y.game.example") {
		t.Fatal("incorrect dynamic scope")
	}
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	p.sessions = map[string]map[net.Conn]struct{}{"open.example": {a: {}}}
	p.dynamicSessions = map[net.Conn]bool{a: true}
	p.ReplacePolicy([]string{}, nil, false)
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("dynamic stream survived: %v", err)
	}
}

func TestGamingManagedParentAndExceptions(t *testing.T) {
	p := &Proxy{targets: map[string]string{"game.example": "managed", "dev.example": "developer"}}
	for _, all := range []bool{false, true} {
		p.ReplacePolicy([]string{}, map[string]string{"game.example": "hijack", "*.except.game.example": "normal", "x.except.game.example": "hijack", "blocked.game.example": "block", "route.example": "route"}, all)
		for name, want := range map[string]string{"play.game.example": "managed", "x.except.game.example": "", "y.except.game.example": "", "blocked.game.example": "", "route.example": ""} {
			if target, dynamic := p.destinationLocked(name, true); target != want || dynamic {
				t.Fatalf("%s: %q dynamic=%v", name, target, dynamic)
			}
		}
		if target, dynamic := p.destinationLocked("dev.example", false); target != "developer" || dynamic {
			t.Fatal("developer changed")
		}
		if target, dynamic := p.destinationLocked("dev.example", true); target != "" || dynamic != all {
			t.Fatal("developer-only policy leaked")
		}
	}
}
