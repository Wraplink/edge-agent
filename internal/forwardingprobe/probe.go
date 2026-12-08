// Package forwardingprobe verifies a controlled echo destination through an
// existing route. Run it from an independent, authorized monitoring host.
package forwardingprobe

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"time"
)

// Check verifies a fresh challenge echoed by a controlled TCP or UDP endpoint.
// It does not provision routes or grant source access.
func Check(ctx context.Context, protocol, address string, timeout time.Duration) (time.Duration, error) {
	if protocol != "tcp" && protocol != "udp" {
		return 0, fmt.Errorf("unsupported probe protocol")
	}
	if timeout <= 0 {
		return 0, fmt.Errorf("probe timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return 0, err
	}
	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, protocol, address)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	n, err := conn.Write(challenge[:])
	if err != nil {
		return 0, err
	}
	if n != len(challenge) {
		return 0, io.ErrShortWrite
	}
	var response [33]byte
	if protocol == "udp" {
		n, err = conn.Read(response[:])
	} else {
		n, err = io.ReadFull(conn, response[:32])
	}
	if err != nil {
		return 0, err
	}
	if n != len(challenge) || subtle.ConstantTimeCompare(response[:32], challenge[:]) != 1 {
		return 0, fmt.Errorf("probe challenge mismatch")
	}
	return time.Since(start), nil
}
