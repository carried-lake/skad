package cvesources

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func euvdServer(t *testing.T, fixture string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/search" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("text"); !strings.HasPrefix(got, "CVE-") {
			t.Errorf("text = %q", got)
		}
		w.Write([]byte(fixture))
	}))
}

func TestEUVDCoincidenciaExacta(t *testing.T) {
	server := euvdServer(t, string(readFixture(t, "euvd-search.json")))
	defer server.Close()

	record, err := NewEUVD(server.URL, time.Second).ByID(context.Background(), "CVE-2026-135760")
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	if record.CVSSScore == nil || *record.CVSSScore != 8.6 {
		t.Errorf("CVSS = %v, quería 8.6", record.CVSSScore)
	}
	if record.Severity != "HIGH" {
		t.Errorf("Severity = %q", record.Severity)
	}
	if !strings.Contains(record.Description, "FlexNet") {
		t.Errorf("descripción de otro ítem: %q", record.Description)
	}
}

func TestEUVDSinCoincidencia(t *testing.T) {
	server := euvdServer(t, string(readFixture(t, "euvd-search.json")))
	defer server.Close()

	_, err := NewEUVD(server.URL, time.Second).ByID(context.Background(), "CVE-2026-000000")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, quería ErrNotFound", err)
	}
}

func TestEUVDNormalizaFechas(t *testing.T) {
	server := euvdServer(t, string(readFixture(t, "euvd-search.json")))
	defer server.Close()

	record, err := NewEUVD(server.URL, time.Second).ByID(context.Background(), "CVE-2026-135760")
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	want := time.Date(2026, 12, 4, 22, 5, 34, 0, time.UTC)
	if !record.Published.Equal(want) {
		t.Errorf("Published = %v, quería %v", record.Published, want)
	}
}
