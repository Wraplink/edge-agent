package dataplane

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/wraplink/edge-agent/internal/config"
	"github.com/wraplink/edge-agent/scripts"
)

// ConfigureRouteEgress enables host egress setup before publishing a route.
// A mapping belongs to the advertised IP and can be reused across leases.
func (m *Manager) ConfigureRouteEgress(mappings map[string]config.RouteEgressConfig) {
	if len(mappings) == 0 {
		return
	}
	m.prepareEgress = func(ctx context.Context, address string) error {
		mapping, ok := mappings[address]
		if !ok {
			return fmt.Errorf("no egress mapping configured for assigned IP")
		}

		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "-s", "--", "apply", address,
			mapping.Interface, mapping.Gateway, strconv.Itoa(mapping.Table), strconv.Itoa(mapping.RulePriority))
		cmd.Stdin = strings.NewReader(scripts.FullRouteEgress)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("apply host egress: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return nil
	}
}
