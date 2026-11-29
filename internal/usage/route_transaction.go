package usage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

const routeCheckpointFile = ".route-checkpoint"
const routeTransactionFile = ".route-transaction"

type routeTransaction struct {
	Checkpoint json.RawMessage
	Reports    []Report
}

// recoverRouteTransactionLocked completes a published sample before the sender
// can see its reports. Replays retain their original report sequence numbers.
func (o *Outbox) recoverRouteTransactionLocked() error {
	path := filepath.Join(o.dir, routeTransactionFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var tx routeTransaction
	if err := json.Unmarshal(data, &tx); err != nil {
		return fmt.Errorf("decode route usage transaction: %w", err)
	}
	for _, report := range tx.Reports {
		if err := report.Validate(); err != nil {
			return err
		}
		existing, err := os.ReadFile(o.filename(report.Sequence))
		if errors.Is(err, os.ErrNotExist) {
			if err := o.enqueueLocked(report); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		var saved Report
		if err := json.Unmarshal(existing, &saved); err != nil || !reflect.DeepEqual(saved, report) {
			return fmt.Errorf("conflicting route usage report at sequence %d", report.Sequence)
		}
	}
	if err := o.replaceRouteFile(routeCheckpointFile, tx.Checkpoint); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDirectory(o.dir)
}

func (o *Outbox) replaceRouteFile(name string, data []byte) error {
	file, err := os.CreateTemp(o.dir, ".route-usage-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(o.dir, name)); err != nil {
		return err
	}
	return syncDirectory(o.dir)
}

// EnsureRouteUsageBoot drops the baseline only after a verified kernel reboot.
// Pending reports remain replayable. A new kernel has no old counter objects.
func (o *Outbox) EnsureRouteUsageBoot(bootID string) error {
	bootID = strings.TrimSpace(bootID)
	if bootID == "" {
		return fmt.Errorf("kernel boot ID is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.recoverRouteTransactionLocked(); err != nil {
		return err
	}
	const name = ".route-boot-id"
	previous, err := os.ReadFile(filepath.Join(o.dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if string(previous) == bootID {
		return nil
	}
	if len(previous) != 0 {
		if err := os.Remove(filepath.Join(o.dir, routeCheckpointFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return o.replaceRouteFile(name, []byte(bootID))
}
