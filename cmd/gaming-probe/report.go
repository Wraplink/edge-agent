package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

func report(ctx context.Context, backend string, result map[string]any) error {
	if reason, ok := result["failureReason"].(string); ok {
		runes := []rune(reason)
		if len(runes) > 120 {
			result["failureReason"] = string(runes[:120])
		}
	}
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, backend+"/api/v1/internal/network/agents/gaming-health", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("invalid report request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarding-Monitor-Key", strings.TrimSpace(os.Getenv("WRAPLINK_FORWARDING_MONITOR_KEY")))
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("health report transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health report rejected: HTTP %d", resp.StatusCode)
	}
	return nil
}
