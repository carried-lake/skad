package cvesources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/nvd"
)

type fakeNVDClient struct {
	cve   *nvd.CVE
	err   error
	calls int
}

func (f *fakeNVDClient) GetByID(context.Context, string) (*nvd.CVE, error) {
	f.calls++
	return f.cve, f.err
}

func TestNVDEnriqueceCPEAndCVSS(t *testing.T) {
	score := 9.1
	client := &fakeNVDClient{cve: &nvd.CVE{
		ID: "CVE-2026-1234", Description: "nvd", Severity: "CRITICAL",
		CVSSScore: &score, CVSSVector: "CVSS:3.1/X",
		Products: []nvd.Product{{Vendor: "apache", Product: "http_server", CPE: "cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"}},
	}}
	record, err := NewNVD(client, true).ByID(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	if record.CVSSScore == nil || *record.CVSSScore != 9.1 || record.CVSSVector == "" {
		t.Errorf("CVSS incompleto: %+v", record)
	}
	if len(record.Products) != 1 || record.Products[0].CPE == "" {
		t.Errorf("CPE ausente: %+v", record.Products)
	}
}

func TestNVDSinKeySeOmite(t *testing.T) {
	client := &fakeNVDClient{cve: &nvd.CVE{ID: "CVE-2026-1234"}}
	_, err := NewNVD(client, false).ByID(context.Background(), "CVE-2026-1234")
	if !errors.Is(err, ErrSkipped) {
		t.Fatalf("err = %v, quería ErrSkipped", err)
	}
	if client.calls != 0 {
		t.Errorf("llamadas = %d, quería 0", client.calls)
	}
}

func TestNVDFalloConservaBase(t *testing.T) {
	circl := &fakeSource{name: SourceCIRCL, rec: Record{
		CVEID: "CVE-2026-4321", Description: "base", Severity: "HIGH",
	}}
	fallando := &NVD{client: &fakeNVDClient{err: fmt.Errorf("403")}, enabled: true}
	euvd := &fakeSource{name: SourceEUVD, err: ErrNotFound}
	chain := NewChain(Options{Sources: []Source{circl, fallando, euvd}})

	record, err := chain.Resolve(context.Background(), "CVE-2026-4321")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if record.Description != "base" || record.Severity != "HIGH" {
		t.Errorf("se perdió la base: %+v", record)
	}
	joined := strings.Join(record.Warnings, "; ")
	if !strings.Contains(joined, "nvd") {
		t.Errorf("warnings = %v", record.Warnings)
	}
}
