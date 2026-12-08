package forwardingprobe

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestCheckTCP(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(time.Second))
			var b [32]byte
			if _, err := io.ReadFull(c, b[:]); err == nil {
				if mismatch {
					b[0] ^= 1
				}
				_, _ = c.Write(b[:])
			}
		}()
		_, err = Check(context.Background(), "tcp", l.Addr().String(), time.Second)
		_ = l.Close()
		if (err != nil) != mismatch {
			t.Fatalf("mismatch=%v: %v", mismatch, err)
		}
	}
}

func TestCheckUDP(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			var b [64]byte
			n, addr, err := c.ReadFrom(b[:])
			if err == nil {
				if mismatch {
					b[0] ^= 1
				}
				_, _ = c.WriteTo(b[:n], addr)
			}
		}()
		_, err = Check(context.Background(), "udp", c.LocalAddr().String(), time.Second)
		_ = c.Close()
		if (err != nil) != mismatch {
			t.Fatalf("mismatch=%v: %v", mismatch, err)
		}
	}
}

func TestCheckTimeout(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := Check(context.Background(), "udp", c.LocalAddr().String(), 30*time.Millisecond); err == nil {
		t.Fatal("expected timeout")
	}
}

func TestCheckCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Check(ctx, "tcp", "127.0.0.1:1", time.Second); err == nil {
		t.Fatal("expected cancellation error")
	}
}

func TestCheckInvalidConfig(t *testing.T) {
	if _, err := Check(context.Background(), "icmp", "", time.Second); err == nil {
		t.Fatal("expected unsupported protocol error")
	}
	if _, err := Check(context.Background(), "tcp", "", 0); err == nil {
		t.Fatal("expected invalid timeout error")
	}
}
