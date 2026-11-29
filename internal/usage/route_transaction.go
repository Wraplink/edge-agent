package usage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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
