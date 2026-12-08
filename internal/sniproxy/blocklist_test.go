package sniproxy

import (
	"context"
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
