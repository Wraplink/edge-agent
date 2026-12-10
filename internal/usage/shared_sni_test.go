package usage

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	forward := client.NewSNIForwarder(t.Context(), outbox, "edge-test", "192.0.2.1")
	var dst bytes.Buffer
	n, err := forward(&dst, []byte("abcd"), true)
	if n != 2 || dst.String() != "ab" || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("forwarded %d %q: %v", n, dst.String(), err)
	}
	pending, err := outbox.Pending()
	if err != nil || len(pending) != 1 || pending[0].AllowanceID != id {
		t.Fatalf("missing settlement: %+v %v", pending, err)
	}
	if err = client.Submit(t.Context(), pending[0]); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(operations, ","); got != "reserve,activate,settle" {
		t.Fatalf("unexpected operation order: %s", got)
	}
}
