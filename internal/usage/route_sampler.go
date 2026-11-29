package usage

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// RouteCounter is a cumulative kernel byte counter for one routed client.
// The caller must only supply counters from FORWARD traffic belonging to
// WrapLink route leases, never SNI proxy or unrelated host traffic.
type RouteCounter struct {
	Key           string
	ClientIP      string
	EntitlementID string `json:",omitempty"`
	Direction     string // upload or download
	Bytes         uint64
	// Retired means the kernel object can no longer count packets. The final
	// value must remain readable until its checkpoint is durable.
	Retired bool `json:",omitempty"`
	// StartedAt is when a new, zero-valued counter was installed.
	// RetiredAt is when its rule was detached, before the final read.
	StartedAt time.Time `json:",omitzero"`
	RetiredAt time.Time `json:",omitzero"`
}

// RouteDelta is the interval measurement for a single routed client.
type RouteDelta struct {
	ClientIP        string
	EntitlementID   string
	UploadedBytes   uint64
	DownloadedBytes uint64
	StartedAt       time.Time
	EndedAt         time.Time
}

// RouteSampler converts cumulative per-client nftables counters to intervals.
// It is not crash durable: the caller must persist a checkpoint atomically with
// the generated reports before using it for production billing.
type RouteSampler struct {
	previous map[string]RouteCounter
	last     time.Time
}

func NewRouteSampler() *RouteSampler {
	return &RouteSampler{previous: make(map[string]RouteCounter)}
}

// Sample initializes its baseline on the first call, so preexisting bytes
// cannot be charged twice. Counters may disappear only after a final retirement sample.
func (s *RouteSampler) Sample(now time.Time, counters []RouteCounter) ([]RouteDelta, error) {
	if now.IsZero() || (!s.last.IsZero() && !now.After(s.last)) {
		return nil, fmt.Errorf("route sample time must increase")
	}
	next := make(map[string]RouteCounter, len(counters))
	for _, c := range counters {
		if c.Key == "" || c.ClientIP == "" || (c.Direction != "upload" && c.Direction != "download") {
			return nil, fmt.Errorf("invalid route counter")
		}
		if _, ok := next[c.Key]; ok {
			return nil, fmt.Errorf("duplicate route counter key %q", c.Key)
		}
		c.StartedAt = c.StartedAt.UTC()
		c.RetiredAt = c.RetiredAt.UTC()
		if c.StartedAt.After(now) || c.RetiredAt.After(now) ||
			(!c.RetiredAt.IsZero() && (!c.Retired || c.RetiredAt.Before(c.StartedAt))) {
			return nil, fmt.Errorf("invalid route counter lifetime for %q", c.Key)
		}
		next[c.Key] = c
	}
	type owner struct {
		clientIP, entitlementID string
		start, end              time.Time
	}
	totals := make(map[owner]*RouteDelta)
	for key, c := range next {
		previous, ok := s.previous[key]
		start := s.last
		if !ok {
			if c.StartedAt.IsZero() {
				if !s.last.IsZero() && c.Bytes != 0 {
					return nil, fmt.Errorf("new route counter %q already contains %d unaccounted bytes", key, c.Bytes)
				}
				continue
			}
			start = c.StartedAt
			previous = RouteCounter{ClientIP: c.ClientIP, EntitlementID: c.EntitlementID, Direction: c.Direction, StartedAt: c.StartedAt}
		}
		if previous.ClientIP != c.ClientIP || previous.EntitlementID != c.EntitlementID || previous.Direction != c.Direction || !previous.StartedAt.Equal(c.StartedAt) {
			return nil, fmt.Errorf("route counter identity changed for %q", key)
		}
		if previous.Retired && (!c.Retired || c.Bytes != previous.Bytes || !previous.RetiredAt.Equal(c.RetiredAt)) {
			return nil, fmt.Errorf("retired route counter %q changed after its final sample", key)
		}
		if c.Bytes < previous.Bytes {
			return nil, fmt.Errorf("route counter reset for %q: previous=%d current=%d", key, previous.Bytes, c.Bytes)
		}
		delta := c.Bytes - previous.Bytes
		if delta == 0 {
			continue
		}
		end := now
		if !c.RetiredAt.IsZero() {
			end = c.RetiredAt
		}
		if !end.After(start) {
			return nil, fmt.Errorf("nonzero usage outside counter lifetime for %q", key)
		}
		identity := owner{c.ClientIP, c.EntitlementID, start, end}
		entry := totals[identity]
		if entry == nil {
			entry = &RouteDelta{ClientIP: c.ClientIP, EntitlementID: c.EntitlementID, StartedAt: start, EndedAt: end}
			totals[identity] = entry
		}
		if c.Direction == "upload" {
			if delta > math.MaxUint64-entry.UploadedBytes {
				return nil, fmt.Errorf("upload counter overflow for client %s", c.ClientIP)
			}
			entry.UploadedBytes += delta
		} else {
			if delta > math.MaxUint64-entry.DownloadedBytes {
				return nil, fmt.Errorf("download counter overflow for client %s", c.ClientIP)
			}
			entry.DownloadedBytes += delta
		}
	}
	for key, counter := range s.previous {
		if _, ok := next[key]; !ok && !counter.Retired {
			return nil, fmt.Errorf("route counter disappeared without reconciliation: %q", key)
		}
	}
	result := make([]RouteDelta, 0, len(totals))
	for _, item := range totals {
		result = append(result, *item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ClientIP != result[j].ClientIP {
			return result[i].ClientIP < result[j].ClientIP
		}
		if result[i].EntitlementID != result[j].EntitlementID {
			return result[i].EntitlementID < result[j].EntitlementID
		}
		if !result[i].StartedAt.Equal(result[j].StartedAt) {
			return result[i].StartedAt.Before(result[j].StartedAt)
		}
		return result[i].EndedAt.Before(result[j].EndedAt)
	})
	s.previous, s.last = next, now.UTC()
	return result, nil
}

// SaveCheckpoint atomically writes the sampler baseline. It is useful for
// recovery, but the caller must coordinate it with durable usage reports to
// avoid losing or double-counting bytes across a crash.
func (s *RouteSampler) SaveCheckpoint(path string) error {
	if path == "" {
		return fmt.Errorf("checkpoint path is required")
	}
	if s.last.IsZero() {
		return fmt.Errorf("cannot save uninitialized route sampler")
	}
	data, err := s.marshalCheckpoint()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".route-checkpoint-*")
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
	if err := os.Rename(temp.Name(), path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

// LoadRouteSampler restores a previously saved baseline, or initializes an
// empty sampler when no checkpoint exists.
func LoadRouteSampler(path string) (*RouteSampler, error) {
	if path == "" {
		return nil, fmt.Errorf("checkpoint path is required")
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return NewRouteSampler(), nil
	}
	if err != nil {
		return nil, err
	}
	var checkpoint struct {
		Previous map[string]RouteCounter `json:"previous"`
		Last     time.Time               `json:"last"`
	}
	if err := json.Unmarshal(data, &checkpoint); err != nil {
		return nil, fmt.Errorf("decode route checkpoint: %w", err)
	}
	if checkpoint.Previous == nil {
		return nil, fmt.Errorf("invalid route checkpoint: missing counters")
	}
	if checkpoint.Last.IsZero() {
		return nil, fmt.Errorf("invalid route checkpoint: missing timestamp")
	}
	for key, c := range checkpoint.Previous {
		if key == "" || c.Key != key || c.ClientIP == "" || (c.Direction != "upload" && c.Direction != "download") {
			return nil, fmt.Errorf("invalid route checkpoint counter %q", key)
		}
	}
	return &RouteSampler{previous: checkpoint.Previous, last: checkpoint.Last}, nil
}

func (s *RouteSampler) marshalCheckpoint() ([]byte, error) {
	return json.Marshal(struct {
		Previous map[string]RouteCounter `json:"previous"`
		Last     time.Time               `json:"last"`
	}{s.previous, s.last})
}
