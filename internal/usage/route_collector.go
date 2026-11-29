package usage

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"
)

// SampleAndQueue commits the sample checkpoint and its reports through a
// replayable outbox transaction. The outbox checkpoint owns the baseline.
func (s *RouteSampler) SampleAndQueue(now time.Time, counters []RouteCounter, outbox *Outbox, agentID string) ([]RouteDelta, error) {
	if outbox == nil || agentID == "" {
		return nil, fmt.Errorf("route usage outbox and agent ID are required")
	}
	outbox.mu.Lock()
	defer outbox.mu.Unlock()

	if err := outbox.recoverRouteTransactionLocked(); err != nil {
		return nil, err
	}
	candidate, err := LoadRouteSampler(filepath.Join(outbox.dir, routeCheckpointFile))
	if err != nil {
		return nil, err
	}
	deltas, err := candidate.Sample(now, counters)
	if err != nil {
		return nil, err
	}
	checkpoint, err := candidate.marshalCheckpoint()
	if err != nil {
		return nil, err
	}
	tx := routeTransaction{Checkpoint: checkpoint}
	for _, delta := range deltas {
		if outbox.sequence == ^uint64(0) {
			return nil, fmt.Errorf("usage sequence exhausted")
		}
		report := Report{
			AgentID: agentID, Sequence: outbox.sequence + 1, ClientIP: delta.ClientIP, EntitlementID: delta.EntitlementID,
			UploadedBytes: delta.UploadedBytes, DownloadedBytes: delta.DownloadedBytes,
			StartedAt: delta.StartedAt, EndedAt: delta.EndedAt,
		}
		if err := report.Validate(); err != nil {
			return nil, err
		}
		if _, err := outbox.reserveSequenceLocked(report.Sequence); err != nil {
			return nil, err
		}
		tx.Reports = append(tx.Reports, report)
	}
	data, err := json.Marshal(tx)
	if err != nil {
		return nil, err
	}
	if err := outbox.replaceRouteFile(routeTransactionFile, data); err != nil {
		return nil, err
	}
	if err := outbox.recoverRouteTransactionLocked(); err != nil {
		return nil, err
	}
	*s = *candidate
	return deltas, nil
}
