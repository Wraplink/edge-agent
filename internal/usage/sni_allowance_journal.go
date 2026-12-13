package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const sniAllowancePrefix = ".sni-allowance-"

type sniAllowanceRecord struct {
	ID               string
	Agent            string
	ExpiresAt        time.Time
	Armed            bool
	Confirmed        bool
	Upload, Download int
}

// One forwarder owns each UUID and serializes its writes. Atomic rename
// publishes complete versions. The single flush loop removes only final
// records or expired records that can no longer admit writes. Independent
// sockets must not serialize fsync on the legacy report sequence lock.
func (o *Outbox) saveSNIAllowance(record sniAllowanceRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return o.replaceRouteFile(sniAllowancePrefix+record.ID, data)
}

func (o *Outbox) sniAllowances() ([]sniAllowanceRecord, error) {
	files, err := os.ReadDir(o.dir)
	if err != nil {
		return nil, err
	}
	var records []sniAllowanceRecord
	for _, file := range files {
		id, ok := strings.CutPrefix(file.Name(), sniAllowancePrefix)
		if !ok {
			continue
		}
		if _, err := uuid.Parse(id); err != nil || !file.Type().IsRegular() {
			return nil, errors.New("invalid SNI allowance file")
		}
		raw, err := os.ReadFile(filepath.Join(o.dir, file.Name()))
		if err != nil {
			return nil, err
		}
		var record sniAllowanceRecord
		if err := json.Unmarshal(raw, &record); err != nil || record.ID != id || record.Agent == "" || record.ExpiresAt.IsZero() {
			return nil, errors.New("invalid SNI allowance record")
		}
		records = append(records, record)
	}
	return records, nil
}

func (o *Outbox) removeSNIAllowance(id string) error {
	if err := os.Remove(filepath.Join(o.dir, sniAllowancePrefix+id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(o.dir)
}

// FlushSNIAllowances retries confirmed settlements. For an interrupted write,
// the operator must confirm the final count before this clears the journal.
func (c Client) FlushSNIAllowances(ctx context.Context, outbox *Outbox, agent string) error {
	// Compare expiry at the start of the snapshot. An unarmed record
	// observed before expiry can still be armed by its live writer.
	observedAt := time.Now()
	records, err := outbox.sniAllowances()
	if err != nil {
		return err
	}
	var result error
	var uploaded, downloaded int64
	var submitted, failed int
	defer func() {
		if len(records) > 0 {
			slog.Info("edge accounting sync", "agent", agent, "source", "edge-sni", "pending_before", len(records), "submitted", submitted, "retry", failed, "uploaded_bytes", uploaded, "downloaded_bytes", downloaded)
		}
	}()
	var wg sync.WaitGroup
	var stats sync.Mutex
	slots := make(chan struct{}, 16)
	for _, record := range records {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			var err error
			if record.Agent != agent {
				err = fmt.Errorf("SNI allowance %s belongs to a different agent", record.ID)
			} else {
				err = c.flushSNIAllowance(ctx, outbox, record, observedAt)
			}
			stats.Lock()
			defer stats.Unlock()
			if err != nil {
				failed++
				result = errors.Join(result, err)
			} else if record.Confirmed {
				submitted++
				uploaded += int64(record.Upload)
				downloaded += int64(record.Download)
			}
		})
	}
	wg.Wait()
	return errors.Join(result, ctx.Err())
}

func (c Client) flushSNIAllowance(ctx context.Context, outbox *Outbox, record sniAllowanceRecord, observedAt time.Time) error {
	payload := map[string]any{"id": record.ID}
	if record.Confirmed || (!record.Armed && !observedAt.Before(record.ExpiresAt)) {
		payload["upload_bytes"] = record.Upload
		payload["download_bytes"] = record.Download
		if err := c.allowance(ctx, record.Agent, "settle", payload, 204, nil); err != nil {
			return err
		}
	} else {
		if observedAt.Before(record.ExpiresAt) {
			return nil
		}
		var receipt struct {
			Reconciled bool `json:"reconciled"`
		}
		if err := c.allowance(ctx, record.Agent, "reconciled", payload, 200, &receipt); err != nil {
			return err
		}
		if !receipt.Reconciled {
			return fmt.Errorf("SNI allowance %s requires reconciliation after interrupted write", record.ID)
		}
	}
	return outbox.removeSNIAllowance(record.ID)
}
