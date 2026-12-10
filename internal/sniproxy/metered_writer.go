package sniproxy

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// meteredWriter records only bytes successfully accepted by the destination.
// When gate is set, it fences the destination write AND its counter update,
// so a checkpoint cannot fall between the two operations.
type meteredWriter struct {
	destination io.Writer
	forward     func(io.Writer, []byte, bool) (int, error)
	upload      bool
	record      func(uint64)
	gate        *sync.RWMutex
	blocked     *atomic.Bool
}

func (w meteredWriter) Write(p []byte) (int, error) {
	if w.gate != nil {
		w.gate.RLock()
		defer w.gate.RUnlock()
	}
	if w.blocked != nil && w.blocked.Load() {
		return 0, fmt.Errorf("forwarding blocked pending entitlement transition")
	}
	var n int
	var err error
	if w.forward != nil {
		n, err = w.forward(w.destination, p, w.upload)
	} else {
		n, err = w.destination.Write(p)
	}
	if n > 0 && w.record != nil {
		w.record(uint64(n))
	}
	return n, err
}
