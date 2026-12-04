package inventory

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/news"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

const catalogConCVEAlertada = `{
  "snapshot": "2026-12-03",
  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 1, "affecting": 1}],
  "cves": [
    {"cve_id": "CVE-2026-93546", "product": "apache2", "severity": "ALTA", "summary": "uno", "fixed_version": "2.4.67-1", "status": "afecta", "source": "apache2"}
  ]
}`

func TestLoadMarcaAlertasDelCSIRT(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", catalogConCVEAlertada),
		Fixtures:    true,
		Runner:      runner,
		News: news.New(news.Options{
			Fixtures:    true,
			FixturePath: filepath.Join("..", "..", "demo", "csirt-alerts.json"),
		}),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	cves, err := bundle.Catalog.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 || len(cves[0].Alerts) == 0 || cves[0].Alerts[0].Code != "AVC26-00739" {
		t.Fatalf("CVE sin alerta: %+v", cves)
	}

	found := false
	for _, candidate := range bundle.Priority.Actuar {
		if candidate.CVEID == "CVE-2026-93546" {
			found = candidate.Alerted && len(candidate.Alerts) > 0
		}
	}
	if !found {
		t.Fatalf("la CVE alertada no subió a actuar: %+v", bundle.Priority.Actuar)
	}

	foundSource := false
	for _, source := range bundle.Sources {
		if source.Name == store.CacheCSIRT && source.UpdatedAt.Equal(time.Date(2026, 12, 1, 17, 42, 0, 0, time.UTC)) {
			foundSource = true
		}
	}
	if !foundSource {
		t.Fatalf("falta la fuente csirt: %+v", bundle.Sources)
	}
}

func TestOutputIncluyeAlertaYFuenteCSIRT(t *testing.T) {
	alert := catalog.Alert{
		Country: "CL", Code: "AVC26-00739", Title: "Microsoft Update Tuesday",
		URL: "https://csirt.gob.cl/alertas/avc26-00739/", Date: "2026-10-13",
	}
	candidates := []priority.Candidate{{
		Key: "cve:CVE-2026-93546", Kind: priority.KindCVE, CVEID: "CVE-2026-93546",
		Severity: "ALTA", Exposed: true, Alerted: true, Alerts: []catalog.Alert{alert},
	}}
	bundle := &Bundle{
		Inventory:     &discovery.Inventory{Services: []discovery.Service{}},
		Candidates:    candidates,
		Priority:      priority.Build(candidates, priority.LevelAlta, 0),
		Sources:       []store.Source{{Name: store.CacheCSIRT, UpdatedAt: time.Date(2026, 12, 1, 17, 42, 0, 0, time.UTC)}},
		Findings:      nil,
		EPSSThreshold: priority.DefaultEPSSThreshold,
	}

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{`"alerted":true`, `"code":"AVC26-00739"`, `"name":"csirt"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("falta %s en %s", want, raw)
		}
	}
}
