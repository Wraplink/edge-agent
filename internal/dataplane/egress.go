package dataplane

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wraplink/edge-agent/internal/config"
	"github.com/wraplink/edge-agent/scripts"
)

// ConfigureRouteEgress enables host egress setup before publishing a route.
// A mapping belongs to the advertised IP and can be reused across leases.
func (m *Manager) ConfigureRouteEgress(automatic bool, mappings map[string]config.RouteEgressConfig, advertised []string) {
	if !automatic && len(mappings) == 0 {
		return
	}
	inventory := make(map[string]bool, len(advertised))
	for _, address := range advertised {
		inventory[strings.TrimSpace(address)] = true
	}
	m.prepareEgress = func(ctx context.Context, address string) error {
		if !inventory[address] {
			return fmt.Errorf("assigned IP is not in backend.route_public_ips")
		}
		mapping := mappings[address]

		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "-s", "--", "apply", address,
			mapping.Interface, mapping.Gateway, optionalRoutingID(mapping.Table), optionalRoutingID(mapping.RulePriority))
		// Give the helper time to remove any partially installed rules.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 10 * time.Second
		cmd.Stdin = strings.NewReader(scripts.FullRouteEgress)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("apply host egress: %w: %s", err, strings.TrimSpace(string(output)))
		}
		if result := strings.TrimSpace(string(output)); result != "" {
			log.Print(result)
		}
		return nil
	}
}

func optionalRoutingID(id int) string {
	if id == 0 {
		return ""
	}
	return strconv.Itoa(id)
}
