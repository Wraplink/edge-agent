package origindns

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestOriginDNSRejectsUnauthenticatedRequests(t *testing.T) {
	handler := Handler{Token: strings.Repeat("a", 32), Upstreams: []string{"1.1.1.1:53"}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/resolve", bytes.NewReader([]byte("invalid")))
	req.Header.Set("Content-Type", "application/dns-message")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d", recorder.Code)
	}
}

func TestOriginDNSRejectsInvalidWireMessage(t *testing.T) {
	handler := Handler{Token: strings.Repeat("a", 32), Upstreams: []string{"1.1.1.1:53"}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/resolve", bytes.NewReader([]byte("invalid")))
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Authorization", "Bearer "+handler.Token)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d", recorder.Code)
	}
}

func TestOriginDNSQuestionValidation(t *testing.T) {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 123, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	name, err := dnsmessage.NewName("example.com.")
	if err != nil {
		t.Fatal(err)
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	if err := builder.Question(question); err != nil {
		t.Fatal(err)
	}
	wire, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	parsed, id, err := parseQuestion(wire, false)
	if err != nil || id != 123 || parsed != question {
		t.Fatalf("parsed=%v id=%d err=%v", parsed, id, err)
	}
	if _, _, err := parseQuestion(wire, true); err == nil {
		t.Fatal("query accepted as response")
	}
}

func TestValidateUpstreams(t *testing.T) {
	for _, upstream := range []string{"127.0.0.1:53", "0.0.0.0:53", "bad", "1.1.1.1:5353"} {
		if err := ValidateUpstreams([]string{upstream}); err == nil {
			t.Errorf("accepted %s", upstream)
		}
	}
	if err := ValidateUpstreams([]string{"1.1.1.1:53"}); err != nil {
		t.Fatal(err)
	}
}

func TestOriginDNSQuestionTypes(t *testing.T) {
	handler := Handler{Token: strings.Repeat("a", 32)}
	name, err := dnsmessage.NewName("example.com.")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		kind dnsmessage.Type
		want int
	}{
		// With no upstreams configured, accepted types reach the upstream
		// failure path. Rejected types fail validation before forwarding.
		{"A", dnsmessage.TypeA, http.StatusBadGateway},
		{"AAAA", dnsmessage.TypeAAAA, http.StatusBadGateway},
		{"CNAME", dnsmessage.TypeCNAME, http.StatusBadGateway},
		{"TXT", dnsmessage.TypeTXT, http.StatusBadGateway},
		{"SOA", dnsmessage.TypeSOA, http.StatusBadGateway},
		{"NS", dnsmessage.TypeNS, http.StatusBadGateway},
		{"MX", dnsmessage.TypeMX, http.StatusBadGateway},
		{"CAA", 257, http.StatusBadGateway},
		{"SRV", dnsmessage.TypeSRV, http.StatusBadGateway},
		{"SVCB", 64, http.StatusBadGateway},
		{"HTTPS", 65, http.StatusBadGateway},
		{"OPT", dnsmessage.TypeOPT, http.StatusBadRequest},
		{"IXFR", 251, http.StatusBadRequest},
		{"AXFR", 252, http.StatusBadRequest},
		{"ANY", dnsmessage.TypeALL, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: 123, RecursionDesired: true},
				Questions: []dnsmessage.Question{{Name: name, Type: tc.kind, Class: dnsmessage.ClassINET}},
			}
			wire, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/resolve", bytes.NewReader(wire))
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Authorization", "Bearer "+handler.Token)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			if recorder.Code != tc.want {
				t.Fatalf("status=%d, want %d", recorder.Code, tc.want)
			}
		})
	}
}
