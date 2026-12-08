package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"time"

	"github.com/wraplink/edge-agent/internal/forwardingprobe"
)

type result struct {
	Protocol string `json:"protocol"`
	Status string `json:"status"`
	LatencyMs *float64 `json:"latencyMs,omitempty"`
	CheckedAt time.Time `json:"checkedAt"`
	Error string `json:"error,omitempty"`
}

func main() {
	os.Exit(run())
}

func run() int {
	address := flag.String("address", "", "Controlled route endpoint (IP:port)")
	protocol := flag.String("protocol", "tcp", "tcp or udp")
	timeout := flag.Duration("timeout", 5*time.Second, "Probe timeout")
	flag.Parse()
	host, port, err := net.SplitHostPort(*address)
	if err != nil || net.ParseIP(host) == nil || port == "" || *timeout <= 0 || (*protocol != "tcp" && *protocol != "udp") {
		fmt.Fprintln(os.Stderr, "invalid probe configuration")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	elapsed, err := forwardingprobe.Check(ctx, *protocol, *address, *timeout)
	r := result{Protocol: *protocol, Status: "healthy", CheckedAt: time.Now().UTC()}
	code := 0
	if err != nil {
		r.Status = "failed"
		r.Error = err.Error()
		code = 1
	} else {
		ms := float64(elapsed) / float64(time.Millisecond)
		r.LatencyMs = &ms
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return code
}
