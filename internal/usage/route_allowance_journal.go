package usage

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

// RouteAllowanceRecord retains the settlement identity across process restarts.
// BootID distinguishes a process restart from a lost kernel counter.
type RouteAllowanceRecord struct {
	RouteAllowance
	BootID           string
	Address          string
	ClientIP         string
	Armed            bool
	Final            bool
	Upload, Download int64
}

func (o *Outbox) SaveRouteAllowance(record RouteAllowanceRecord) error {
	if record.ID == uuid.Nil || record.BootID == "" || record.Address == "" {
		return errors.New("invalid route allowance journal record")
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.replaceRouteFile(routeAllowanceFile(record.ID), data)
}

func routeAllowanceFile(id uuid.UUID) string { return ".route-allowance-" + id.String() }

func (o *Outbox) RouteAllowances() ([]RouteAllowanceRecord, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	files, err := os.ReadDir(o.dir)
	if err != nil {
		return nil, err
	}
	var records []RouteAllowanceRecord
	for _, file := range files {
		if !strings.HasPrefix(file.Name(), ".route-allowance-") {
			continue
		}
		if !file.Type().IsRegular() {
			return nil, errors.New("invalid route allowance file")
		}
		raw, err := os.ReadFile(filepath.Join(o.dir, file.Name()))
		if err != nil {
			return nil, err
		}
		var record RouteAllowanceRecord
		if err = json.Unmarshal(raw, &record); err != nil || record.ID == uuid.Nil || file.Name() != routeAllowanceFile(record.ID) {
			return nil, errors.New("invalid route allowance record")
		}
		records = append(records, record)
	}
	return records, nil
}

func (o *Outbox) RemoveRouteAllowance(id uuid.UUID) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := os.Remove(filepath.Join(o.dir, routeAllowanceFile(id))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(o.dir)
}
