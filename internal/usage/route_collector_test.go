package usage

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSampleAndQueue(t *testing.T) {
	outbox, err := OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := NewRouteSampler()
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	counters := []RouteCounter{{Key: "a", ClientIP: "192.0.2.1", Direction: "upload", Bytes: 100}}
	if _, err = s.SampleAndQueue(now, counters, outbox, "edge-01"); err != nil {
		t.Fatal(err)
	}
	counters[0].Bytes = 200
	deltas, err := s.SampleAndQueue(now.Add(time.Minute), counters, outbox, "edge-01")
	if err != nil || len(deltas) != 1 || deltas[0].UploadedBytes != 100 {
		t.Fatalf("delta: %+v %v", deltas, err)
	}
	pending, err := outbox.Pending()
	if err != nil || len(pending) != 1 || pending[0].UploadedBytes != 100 {
		t.Fatalf("pending: %+v %v", pending, err)
	}
	if _, err = s.SampleAndQueue(now.Add(2*time.Minute), counters, outbox, "edge-01"); err != nil {
		t.Fatal(err)
	}
	pending, err = outbox.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("duplicate: %+v %v", pending, err)
	}
}

func TestSampleAndQueueFailurePreservesBaseline(t *testing.T) {
	s := NewRouteSampler()
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	counters := []RouteCounter{{Key: "a", ClientIP: "192.0.2.1", Direction: "upload", Bytes: 100}}
	if _, err := s.SampleAndQueue(now, counters, nil, "edge-01"); err == nil {
		t.Fatal("expected missing outbox failure")
	}
	if !s.last.IsZero() {
		t.Fatal("failed collection changed baseline")
	}
}

// Simulate a crash after the report file was written but before its
// checkpoint was committed. Recovery must retain the delivery identity.
func TestRouteUsageRecoversPartiallyCommittedSample(t *testing.T) {
	dir := t.TempDir()
	outbox, err := OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	counter := RouteCounter{Key: "a", ClientIP: "192.0.2.1", Direction: "upload", Bytes: 100}
	sampler := NewRouteSampler()
	if _, err := sampler.SampleAndQueue(now, []RouteCounter{counter}, outbox, "edge-01"); err != nil {
		t.Fatal(err)
	}
	counter.Bytes = 200
	if _, err := sampler.Sample(now.Add(time.Minute), []RouteCounter{counter}); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := sampler.marshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	sequence, err := outbox.ReserveSequence()
	if err != nil {
		t.Fatal(err)
	}
	report := Report{AgentID: "edge-01", Sequence: sequence, ClientIP: counter.ClientIP, UploadedBytes: 100, StartedAt: now, EndedAt: now.Add(time.Minute)}
	data, err := json.Marshal(routeTransaction{Checkpoint: checkpoint, Reports: []Report{report}})
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.replaceRouteFile(routeTransactionFile, data); err != nil {
		t.Fatal(err)
	}
	if err := outbox.Enqueue(report); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopened.Pending()
	if err != nil || len(recovered) != 1 || recovered[0].Sequence != sequence {
		t.Fatalf("recovered reports = %+v, err = %v", recovered, err)
	}
	if err := reopened.Acknowledge(sequence); err != nil {
		t.Fatal(err)
	}
	deltas, err := NewRouteSampler().SampleAndQueue(now.Add(2*time.Minute), []RouteCounter{counter}, reopened, "edge-01")
	if err != nil || len(deltas) != 0 {
		t.Fatalf("data was accounted twice: %+v, err = %v", deltas, err)
	}
}

func TestRouteUsageRetirementSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	outbox, err := OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	counter := RouteCounter{Key: "old-route", ClientIP: "192.0.2.1", Direction: "upload"}
	sampler := NewRouteSampler()
	if _, err := sampler.SampleAndQueue(start, []RouteCounter{counter}, outbox, "edge-01"); err != nil {
		t.Fatal(err)
	}
	counter.Bytes = 100
	counter.Retired = true
	if _, err := sampler.SampleAndQueue(start.Add(time.Minute), []RouteCounter{counter}, outbox, "edge-01"); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	sampler = NewRouteSampler()
	for i, counters := range [][]RouteCounter{{counter}, nil} {
		now := start.Add(time.Duration(i+2) * time.Minute)
		deltas, err := sampler.SampleAndQueue(now, counters, reopened, "edge-01")
		if err != nil || len(deltas) != 0 {
			t.Fatalf("retirement replay %d produced %+v, err = %v", i, deltas, err)
		}
	}
	pending, err := reopened.Pending()
	if err != nil || len(pending) != 1 || pending[0].UploadedBytes != 100 {
		t.Fatalf("pending = %+v, err = %v", pending, err)
	}
}

func TestRouteUsageKeepsEntitlementsOnSharedIPSeparate(t *testing.T) {
	outbox, err := OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	counters := []RouteCounter{
		{Key: "previous-grant", ClientIP: "192.0.2.1", EntitlementID: "11111111-1111-4111-8111-111111111111", Direction: "upload"},
		{Key: "successor-grant", ClientIP: "192.0.2.1", EntitlementID: "22222222-2222-4222-8222-222222222222", Direction: "upload"},
	}
	sampler := NewRouteSampler()
	if _, err := sampler.SampleAndQueue(now, counters, outbox, "edge-01"); err != nil {
		t.Fatal(err)
	}
	counters[0].Bytes = 100
	counters[1].Bytes = 250
	if _, err := sampler.SampleAndQueue(now.Add(time.Minute), counters, outbox, "edge-01"); err != nil {
		t.Fatal(err)
	}
	pending, err := outbox.Pending()
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending = %+v, err = %v", pending, err)
	}
	for i, report := range pending {
		if report.EntitlementID != counters[i].EntitlementID || report.UploadedBytes != counters[i].Bytes {
			t.Fatalf("incorrect attribution: %+v for %+v", report, counters[i])
		}
	}
}
