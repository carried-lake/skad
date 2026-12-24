package cvesources

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCIRCLByID(t *testing.T) {
	fixture := readFixture(t, "cve5-circl.json")
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.Write(fixture)
	}))
	defer server.Close()

	client := NewCIRCL(server.URL, 2*time.Second)
	record, err := client.ByID(context.Background(), "cve-2021-44228")
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	if gotPath != "/api/cve/CVE-2021-44228" {
		t.Errorf("path = %q", gotPath)
	}
	if record.CVEID != "CVE-2021-44228" || record.CVSSScore == nil {
		t.Errorf("registro incompleto: %+v", record)
	}
}

func TestCIRCLEstados(t *testing.T) {
	t.Run("404 no encontrada", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		defer server.Close()
		_, err := NewCIRCL(server.URL, time.Second).ByID(context.Background(), "CVE-2026-0001")
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("500 no disponible", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()
		_, err := NewCIRCL(server.URL, time.Second).ByID(context.Background(), "CVE-2026-0001")
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("timeout no disponible", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(100 * time.Millisecond)
		}))
		defer server.Close()
		_, err := NewCIRCL(server.URL, 20*time.Millisecond).ByID(context.Background(), "CVE-2026-0001")
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("429 reintenta", func(t *testing.T) {
		fixture := readFixture(t, "cve5-circl.json")
		attempts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			if attempts == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Write(fixture)
		}))
		defer server.Close()
		record, err := NewCIRCL(server.URL, 5*time.Second).ByID(context.Background(), "CVE-2021-44228")
		if err != nil {
			t.Fatalf("ByID: %v", err)
		}
		if attempts != 2 || record.CVEID == "" {
			t.Errorf("attempts=%d record=%+v", attempts, record)
		}
	})
}

func TestListadoCIRCLFiltraSince(t *testing.T) {
	body := `[
		{"id": "CVE-2026-9001", "modified": "2026-12-01T10:00:00+00:00"},
		{"id": "CVE-2026-9002", "modified": "2026-11-01T10:00:00+00:00"},
		{"id": "GHSA-xxxx-yyyy-zzzz", "modified": "2026-12-02T10:00:00+00:00", "aliases": ["CVE-2026-9003"]}
	]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/last" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.Write([]byte(body))
	}))
	defer server.Close()

	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ids, err := NewCIRCL(server.URL, time.Second).List(context.Background(), since)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	joined := strings.Join(ids, ",")
	if !strings.Contains(joined, "CVE-2026-9001") || !strings.Contains(joined, "CVE-2026-9003") {
		t.Errorf("faltan ids nuevos: %v", ids)
	}
	if strings.Contains(joined, "CVE-2026-9002") {
		t.Errorf("incluyó un id viejo: %v", ids)
	}
}

func TestCVEOrgByIDUsaMismaRutaCVE5(t *testing.T) {
	fixture := readFixture(t, "cve5-circl.json")
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Write(fixture)
	}))
	defer server.Close()

	client := NewCVEOrg(server.URL, time.Second)
	record, err := client.ByID(context.Background(), "cve-2021-44228")
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	if gotPath != "/api/cve/CVE-2021-44228" || record.CVEID != "CVE-2021-44228" {
		t.Fatalf("path=%q record=%+v", gotPath, record)
	}
	if DefaultCVEOrgURL != "https://cveawg.mitre.org" {
		t.Fatalf("DefaultCVEOrgURL = %q", DefaultCVEOrgURL)
	}
}

func TestCVEOrgSinListYConNombreHistorico(t *testing.T) {
	client := NewCVEOrg("", time.Second)
	if client.Name() != SourceCIRCL {
		t.Fatalf("Name = %q, quiero %q", client.Name(), SourceCIRCL)
	}
	if _, ok := reflect.TypeOf(client).MethodByName("List"); ok {
		t.Fatal("CVEOrg no debe exponer List()")
	}
}
