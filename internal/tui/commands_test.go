package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
)

type fakeRunner struct {
	outputs map[string][]byte
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + args[0]
	}
	if out, ok := f.outputs[key]; ok {
		return out, nil
	}
	return nil, nil
}

type fakeStore struct {
	cves []catalog.CVE
	err  error
}

func (f *fakeStore) Load(context.Context) error { return nil }
func (f *fakeStore) Snapshot() string           { return "2026-12-03" }
func (f *fakeStore) ByProducts(_ context.Context, _ []string) ([]catalog.CVE, error) {
	return f.cves, f.err
}
func (f *fakeStore) Counts(context.Context) (map[string]catalog.Count, error) {
	return map[string]catalog.Count{"apache2": {Reviewed: 1}}, nil
}

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("escribir %s: %v", name, err)
	}
	return path
}

func commandsOptions(t *testing.T) inventory.Options {
	t.Helper()
	mapping := writeTemp(t, "mapping.json", `{
	  "apache2": {
	    "label": "Apache HTTP Server",
	    "sources": ["apache2"],
	    "units": ["apache2"],
	    "images": [],
	    "ports": [80],
	    "catalog": true
	  }
	}`)
	cat := writeTemp(t, "catalog.json", `{
	  "snapshot": "2026-12-03",
	  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 1, "affecting": 0}],
	  "cves": [
	    {"cve_id": "CVE-2026-0001", "product": "apache2", "severity": "ALTA", "summary": "uno", "fixed_version": "2.4.67-1", "status": "no_afecta", "source": "apache2"}
	  ]
	}`)

	return inventory.Options{
		MappingPath: mapping,
		CatalogPath: cat,
		Fixtures:    true,
		Runner: &fakeRunner{outputs: map[string][]byte{
			"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
			"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
			"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
			"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
			"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
			"podman ps":     []byte(`[]`),
		}},
	}
}

func TestDiscoverCmdDevuelveInventoryMsg(t *testing.T) {
	msg := discoverCmd(context.Background(), commandsOptions(t))()
	inventoryResult, ok := msg.(inventoryMsg)
	if !ok {
		t.Fatalf("msg = %T, quiero inventoryMsg", msg)
	}
	if inventoryResult.bundle == nil {
		t.Fatal("bundle nil")
	}
	defer inventoryResult.bundle.Close()

	if inventoryResult.bundle.Source != inventory.SourceFixtures {
		t.Fatalf("origen = %q", inventoryResult.bundle.Source)
	}
	inv := inventoryResult.bundle.Inventory
	if inv.Totals.Services != 1 || inv.Totals.Reviewed != 1 {
		t.Fatalf("totales = %+v", inv.Totals)
	}
	if len(inv.All) != 1 || inv.All[0].Product != "apache2" {
		t.Fatalf("servicios = %+v", inv.All)
	}
}

func TestRefreshCmdVuelveADescubrir(t *testing.T) {
	msg := refreshCmd(context.Background(), commandsOptions(t))()
	inventoryResult, ok := msg.(inventoryMsg)
	if !ok {
		t.Fatalf("msg = %T, quiero inventoryMsg", msg)
	}
	defer inventoryResult.bundle.Close()
}

func TestDiscoverCmdDevuelveErrMsg(t *testing.T) {
	msg := discoverCmd(context.Background(), inventory.Options{
		MappingPath: filepath.Join(t.TempDir(), "no-existe.json"),
		CatalogPath: filepath.Join(t.TempDir(), "no-existe-catalog.json"),
		Fixtures:    true,
	})()
	if _, ok := msg.(errMsg); !ok {
		t.Fatalf("msg = %T, quiero errMsg", msg)
	}
}

func TestCatalogCmdDevuelveCVEs(t *testing.T) {
	store := &fakeStore{cves: []catalog.CVE{{CVEID: "CVE-2026-0001", Product: "apache2"}}}
	msg := catalogCmd(context.Background(), store, []string{"apache2"})()
	cves, ok := msg.(cvesMsg)
	if !ok {
		t.Fatalf("msg = %T, quiero cvesMsg", msg)
	}
	if len(cves.cves) != 1 || cves.cves[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("cves = %+v", cves.cves)
	}
}

func TestCatalogCmdDevuelveErrMsg(t *testing.T) {
	store := &fakeStore{err: errors.New("postgres caído")}
	msg := catalogCmd(context.Background(), store, []string{"apache2"})()
	if _, ok := msg.(errMsg); !ok {
		t.Fatalf("msg = %T, quiero errMsg", msg)
	}
}
