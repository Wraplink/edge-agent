package usage

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Outbox stores immutable reports as one file per sequence. Files are
// synchronized and atomically renamed before Enqueue returns.
type Outbox struct {
	mu       sync.Mutex
	dir      string
	sequence uint64
}

func OpenOutbox(dir string) (*Outbox, error) {
	if dir == "" {
		return nil, fmt.Errorf("usage outbox directory is required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	o := &Outbox{dir: dir}
	data, err := os.ReadFile(filepath.Join(dir, ".sequence"))
	if err == nil {
		o.sequence, err = strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid usage sequence: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return o, nil
}

// EnqueueNext reserves a sequence and persists the report under the outbox
// lock. It prevents other goroutines using this outbox from interleaving
// sequence allocation with report publication. A failed enqueue may leave a
// sequence gap; it never silently retries with a different report identity.
// This is not an atomic transaction with an external traffic counter.
func (o *Outbox) EnqueueNext(report Report) (uint64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.sequence == ^uint64(0) {
		return 0, fmt.Errorf("usage sequence exhausted")
	}
	next := o.sequence + 1
	report.Sequence = next
	if err := report.Validate(); err != nil {
		return 0, err
	}
	// Persist the monotonic sequence before publishing its report.
	if _, err := o.reserveSequenceLocked(next); err != nil {
		return 0, err
	}
	if err := o.enqueueLocked(report); err != nil {
		return 0, err
	}
	return next, nil
}

func (o *Outbox) filename(sequence uint64) string {
	return filepath.Join(o.dir, fmt.Sprintf("%020d.json", sequence))
}

// ReserveSequence persists the next monotonic sequence before it is used.
// Callers must ensure only one process owns a given outbox directory.
func (o *Outbox) ReserveSequence() (uint64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.sequence == ^uint64(0) {
		return 0, fmt.Errorf("usage sequence exhausted")
	}
	return o.reserveSequenceLocked(o.sequence + 1)
}

func (o *Outbox) reserveSequenceLocked(next uint64) (uint64, error) {
	temp, err := os.CreateTemp(o.dir, ".sequence-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.WriteString(strconv.FormatUint(next, 10)); err != nil {
		temp.Close()
		return 0, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return 0, err
	}
	if err := temp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(temp.Name(), filepath.Join(o.dir, ".sequence")); err != nil {
		return 0, err
	}
	if err := syncDirectory(o.dir); err != nil {
		return 0, err
	}
	o.sequence = next
	return next, nil
}

func (o *Outbox) Enqueue(report Report) error {
	if err := report.Validate(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.enqueueLocked(report)
}

func (o *Outbox) enqueueLocked(report Report) error {
	path := o.filename(report.Sequence)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("usage sequence %d already exists", report.Sequence)
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(o.dir, ".usage-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	// A hard link atomically publishes the fully synced temp file without
	// replacing an existing sequence (even across separate processes).
	if err := os.Link(temp.Name(), path); err != nil {
		return err
	}
	if err := os.Remove(temp.Name()); err != nil {
		return err
	}
	return syncDirectory(o.dir)
}

func (o *Outbox) Pending() ([]Report, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.recoverRouteTransactionLocked(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(o.dir)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var reports []Report
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(o.dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var report Report
		if err := json.Unmarshal(data, &report); err != nil {
			return nil, fmt.Errorf("decode %s: %w", entry.Name(), err)
		}
		if err := report.Validate(); err != nil {
			return nil, err
		}
		if entry.Name() != fmt.Sprintf("%020d.json", report.Sequence) {
			return nil, fmt.Errorf("usage report sequence mismatch: %s", entry.Name())
		}
		reports = append(reports, report)
	}
	return reports, nil
}

// Acknowledge deletes a report only after the backend confirms ingestion.
func (o *Outbox) Acknowledge(sequence uint64) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := os.Remove(o.filename(sequence)); err != nil {
		return err
	}
	return syncDirectory(o.dir)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
