package nvd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMapCVEConservaReferences(t *testing.T) {
	c := cve{
		ID: "CVE-2026-1234",
		References: []referenceJSON{
			{
				URL:    " https://example.com/aviso ",
				Source: " vendor@example.com ",
				Tags:   []string{"Vendor Advisory"},
			},
		},
	}

	got := mapCVE(c)
	if len(got.References) != 1 {
		t.Fatalf("referencias = %+v, quiero 1", got.References)
	}
	ref := got.References[0]
	if ref.URL != "https://example.com/aviso" {
		t.Fatalf("url = %q", ref.URL)
	}
	if ref.Source != "vendor@example.com" {
		t.Fatalf("origen = %q", ref.Source)
	}
	if len(ref.Tags) != 1 || ref.Tags[0] != "Vendor Advisory" {
		t.Fatalf("etiquetas = %+v", ref.Tags)
	}
}

func TestGetByIDConReferences(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"totalResults": 1,
			"vulnerabilities": [{
				"cve": {
					"id": "CVE-2026-1234",
					"vulnStatus": "Analyzed",
					"references": [
						{"url": "https://example.com/prensa", "source": "media@example.com", "tags": ["Press/Media"]},
						{"url": "https://example.com/parche", "source": "vendor@example.com", "tags": ["Patch"]}
					]
				}
			}]
		}`)
	}))
	defer srv.Close()

	c := &Client{httpClient: srv.Client(), baseURL: srv.URL}
	cve, err := c.GetByID(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if cve == nil {
		t.Fatal("GetByID devolvió nil")
	}
	if len(cve.References) != 2 {
		t.Fatalf("referencias = %+v, quiero 2", cve.References)
	}
	if cve.References[0].URL != "https://example.com/prensa" ||
		cve.References[0].Tags[0] != "Press/Media" {
		t.Fatalf("primera referencia = %+v", cve.References[0])
	}
}

func TestGetByIDSinReferences(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"totalResults": 1,
			"vulnerabilities": [{
				"cve": {"id": "CVE-2026-1234", "vulnStatus": "Analyzed"}
			}]
		}`)
	}))
	defer srv.Close()

	c := &Client{httpClient: srv.Client(), baseURL: srv.URL}
	cve, err := c.GetByID(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if cve == nil {
		t.Fatal("GetByID devolvió nil")
	}
	if len(cve.References) != 0 {
		t.Fatalf("referencias = %+v, quiero vacío", cve.References)
	}
}
