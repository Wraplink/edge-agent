package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/wraplink/edge-agent/internal/forwardingprobe"
)

type result struct {
	Protocol  string    `json:"protocol"`
	Status    string    `json:"status"`
	LatencyMs *float64  `json:"latencyMs,omitempty"`
	CheckedAt time.Time `json:"checkedAt"`
	Error     string    `json:"error,omitempty"`
}

func main() {
	os.Exit(run())
}

func run() int {
	address := flag.String("address", "", "Controlled route endpoint (IP:port)")
	protocol := flag.String("protocol", "tcp", "tcp or udp")
	timeout := flag.Duration("timeout", 5*time.Second, "Probe timeout")
	agent := flag.String("agent", "", "Agent ID for reporting")
	backend := flag.String("backend", "", "HTTPS backend base URL (optional)")
	flag.Parse()
	host, port, err := net.SplitHostPort(*address)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || net.ParseIP(host) == nil || portErr != nil || portNumber < 1 || portNumber > 65535 || *timeout <= 0 || (*protocol != "tcp" && *protocol != "udp") {
		fmt.Fprintln(os.Stderr, "invalid probe configuration")
		return 2
	}
	key := strings.TrimSpace(os.Getenv("WRAPLINK_FORWARDING_MONITOR_KEY"))
	if *backend != "" {
		u, err := url.Parse(*backend)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimSpace(*agent) == "" || key == "" {
			fmt.Fprintln(os.Stderr, "invalid reporting configuration")
			return 2
		}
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
	if *backend != "" {
		reason := []rune(r.Error)
		if len(reason) > 120 {
			reason = reason[:120]
		}
		payload, err := json.Marshal(map[string]any{
			"agentId": *agent, "targetIp": host, "protocol": r.Protocol,
			"success": code == 0, "latencyMs": r.LatencyMs,
			"checkedAt": r.CheckedAt, "failureReason": string(reason),
		})
		if err != nil {
			return 2
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(*backend, "/")+"/api/v1/internal/network/agents/forwarding-health", bytes.NewReader(payload))
		if err != nil {
			return 2
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarding-Monitor-Key", key)
		client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, "report delivery failed")
			return 2
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintln(os.Stderr, "report rejected:", resp.StatusCode)
			return 2
		}
	}
	return code
}
