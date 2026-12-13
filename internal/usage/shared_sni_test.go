package usage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedSNIEnforcesAllowanceAndRecordsActualBytes(t *testing.T) {
	outbox, err := OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var id string
	var operations []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer node-token" || r.Header.Get("X-Network-Agent-ID") != "edge-test" {
			w.WriteHeader(401)
			return
		}
		var payload struct {
			ID     string `json:"id"`
			Upload int    `json:"upload_bytes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		operation := strings.TrimPrefix(r.URL.Path, "/api/v1/internal/network/sni-bandwidth/")
		operations = append(operations, operation)
		switch operation {
		case "reserve":
			id = payload.ID
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"ID": id, "SubscriptionID": "test-sub", "Bytes": 2, "ExpiresAt": time.Now().Add(time.Minute)})
		case "activate", "settle":
			if payload.ID != id {
				t.Error("wrong reservation ID")
			}
			if operation == "settle" && payload.Upload != 2 {
				t.Error("incorrect usage")
			}
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	client := Client{URL: server.URL, AgentToken: "node-token", HTTP: server.Client()}
	forward, finish := client.NewSNIForwarder(t.Context(), outbox, "edge-test", "192.0.2.1", "test-sub")
	defer finish()
	var dst bytes.Buffer
	n, err := forward(&dst, []byte("abcd"), true)
	if n != 2 || dst.String() != "ab" || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("forwarded %d %q: %v", n, dst.String(), err)
	}
	outbox, err = OpenOutbox(outbox.dir)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := outbox.sniAllowances()
	if err != nil || len(pending) != 1 || pending[0].ID != id || !pending[0].Confirmed {
		t.Fatalf("missing settlement: %+v %v", pending, err)
	}
	if err = client.FlushSNIAllowances(t.Context(), outbox, "edge-test"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(operations, ","); got != "reserve,activate,settle" {
		t.Fatalf("unexpected operation order: %s", got)
	}
}

func TestSNIJournalRequiresReceiptForInterruptedWrite(t *testing.T) {
	outbox, err := OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i, armed := range []bool{false, true} {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		if err := outbox.saveSNIAllowance(sniAllowanceRecord{
			ID: id, Agent: "edge-test", ExpiresAt: time.Now().Add(-time.Minute), Armed: armed,
		}); err != nil {
			t.Fatal(err)
		}
	}
	outbox, err = OpenOutbox(outbox.dir)
	if err != nil {
		t.Fatal(err)
	}
	var audited atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			ID       string `json:"id"`
			Upload   int    `json:"upload_bytes"`
			Download int    `json:"download_bytes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/settle") && strings.HasSuffix(payload.ID, "0"):
			if payload.Upload != 0 || payload.Download != 0 {
				t.Error("unarmed reservation should have no usage")
			}
			w.WriteHeader(204)
		case strings.HasSuffix(r.URL.Path, "/reconciled") && strings.HasSuffix(payload.ID, "1"):
			_ = json.NewEncoder(w).Encode(map[string]bool{"reconciled": audited.Load()})
		default:
			t.Errorf("unexpected request %s for %s", r.URL.Path, payload.ID)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	client := Client{URL: server.URL, AgentToken: "node-token", HTTP: server.Client()}
	if err := client.FlushSNIAllowances(t.Context(), outbox, "edge-test"); err == nil {
		t.Fatal("interrupted write was not surfaced for reconciliation")
	}
	if records, err := outbox.sniAllowances(); err != nil || len(records) != 1 || !records[0].Armed {
		t.Fatalf("wrong pending records: %+v %v", records, err)
	}
	audited.Store(true)
	if err := client.FlushSNIAllowances(t.Context(), outbox, "edge-test"); err != nil {
		t.Fatal(err)
	}
	if records, err := outbox.sniAllowances(); err != nil || len(records) != 0 {
		t.Fatalf("audited checkpoint remained pending: %+v %v", records, err)
	}
}

func TestSharedSNIRejectsReassignedIPBeforeFirstWrite(t *testing.T) {
	outbox, err := OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/reserve") {
			t.Error("activated a different subscription")
		}
		var request struct{ ID string }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"ID": request.ID, "SubscriptionID": "new", "Bytes": 1, "ExpiresAt": time.Now().Add(time.Minute)})
	}))
	defer server.Close()
	client := Client{URL: server.URL, AgentToken: "test", HTTP: server.Client()}
	forward, finish := client.NewSNIForwarder(t.Context(), outbox, "test", "2001:db8::1", "old")
	defer finish()
	var dst bytes.Buffer
	if n, err := forward(&dst, []byte("x"), true); n != 0 || err == nil || dst.Len() != 0 {
		t.Fatal("forwarded across subscription change")
	}
}

func TestOneAllowanceAcrossSNIWrites(t *testing.T) {
	o, err := OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var in struct{ ID string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		if strings.HasSuffix(r.URL.Path, "/reserve") {
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"ID": in.ID, "SubscriptionID": "s", "Bytes": sniChunk, "ExpiresAt": time.Now().Add(time.Minute)})
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	c := Client{URL: srv.URL, AgentToken: "token", HTTP: srv.Client()}
	f, finish := c.NewSNIForwarder(t.Context(), o, "agent", "192.0.2.1", "s")
	for i := range 16 {
		if n, err := f(io.Discard, make([]byte, 1024), i%2 == 0); err != nil || n != 1024 {
			t.Fatal(n, err)
		}
	}
	finish()
	records, err := o.sniAllowances()
	if err != nil || len(records) != 1 || !records[0].Confirmed || records[0].Upload != 8192 || records[0].Download != 8192 {
		t.Fatal("incorrect totals", records, err)
	}
	if err = c.FlushSNIAllowances(t.Context(), o, "agent"); err != nil || requests.Load() != 3 {
		t.Fatal("unexpected requests", requests.Load(), err)
	}
}
