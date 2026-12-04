package nvd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestGetByIDUsaParametroCveID(t *testing.T) {
	var consulta url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consulta = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"totalResults": 1,
			"vulnerabilities": [{
				"cve": {
					"id": "CVE-2024-1234",
					"published": "2024-01-02T15:04:05.000",
					"lastModified": "2024-02-03T04:05:06.000",
					"vulnStatus": "Analyzed",
					"descriptions": [{"lang": "en", "value": "descripción"}],
					"metrics": {"cvssMetricV31": [{"cvssData": {
						"baseScore": 9.8,
						"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
						"baseSeverity": "CRITICAL"
					}}]},
					"configurations": [{"nodes": [{"cpeMatch": [
						{"criteria": "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"}
					]}]}]
				}
			}]
		}`)
	}))
	defer srv.Close()

	c := &Client{httpClient: srv.Client(), baseURL: srv.URL}
	// La base guarda los ids en minúsculas; NVD espera el parámetro en mayúsculas.
	cve, err := c.GetByID(context.Background(), "cve-2024-1234")
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if cve == nil {
		t.Fatal("GetByID devolvió nil")
	}
	if consulta.Get("cveId") != "CVE-2024-1234" {
		t.Fatalf("cveId = %q, esperado CVE-2024-1234", consulta.Get("cveId"))
	}
	if cve.ID != "CVE-2024-1234" || cve.Severity != "CRITICAL" {
		t.Fatalf("CVE mapeada = %+v", cve)
	}
	if len(cve.Products) != 1 || cve.Products[0].Product != "http_server" {
		t.Fatalf("productos = %+v, esperado http_server", cve.Products)
	}
	if cve.CVSSScore == nil || *cve.CVSSScore != 9.8 {
		t.Fatalf("score = %v, esperado 9.8", cve.CVSSScore)
	}
	want := time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC)
	if !cve.LastModified.Equal(want) {
		t.Fatalf("LastModified = %v, esperado %v", cve.LastModified, want)
	}
}

func TestGetByIDSinResultados(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"totalResults": 0, "vulnerabilities": []}`)
	}))
	defer srv.Close()

	c := &Client{httpClient: srv.Client(), baseURL: srv.URL}
	cve, err := c.GetByID(context.Background(), "CVE-2024-9999")
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if cve != nil {
		t.Fatalf("cve = %+v, esperado nil", cve)
	}
}

func TestGetByIDIgnoraRechazadas(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{
			"totalResults": 1,
			"vulnerabilities": [{"cve": {
				"id": "CVE-2024-9998", "vulnStatus": "Rejected"
			}}]
		}`)
	}))
	defer srv.Close()

	c := &Client{httpClient: srv.Client(), baseURL: srv.URL}
	cve, err := c.GetByID(context.Background(), "CVE-2024-9998")
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if cve != nil {
		t.Fatalf("cve = %+v, esperado nil para Rejected", cve)
	}
}

func TestGetRecentConservaParametros(t *testing.T) {
	var consulta url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consulta = r.URL.Query()
		fmt.Fprint(w, `{"totalResults": 1, "vulnerabilities": [{"cve": {
			"id": "CVE-2024-0001", "vulnStatus": "Analyzed"
		}}]}`)
	}))
	defer srv.Close()

	c := &Client{httpClient: srv.Client(), baseURL: srv.URL}
	since := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	cves, err := c.GetRecent(context.Background(), since, 0)
	if err != nil {
		t.Fatalf("GetRecent: %v", err)
	}
	if len(cves) != 1 {
		t.Fatalf("cves = %d, esperado 1", len(cves))
	}
	if consulta.Get("pubStartDate") == "" || consulta.Get("pubEndDate") == "" {
		t.Fatalf("faltan parámetros de ventana: %v", consulta)
	}
	if consulta.Get("resultsPerPage") != "2000" {
		t.Fatalf("resultsPerPage = %q", consulta.Get("resultsPerPage"))
	}
}

func TestDelayConfigurado(t *testing.T) {
	c := NewClient("")
	if c.Delay() != 6*time.Second {
		t.Fatalf("delay sin API key = %v, esperado 6s", c.Delay())
	}
	c = NewClient("key")
	if c.Delay() != time.Second {
		t.Fatalf("delay con API key = %v, esperado 1s", c.Delay())
	}
}
