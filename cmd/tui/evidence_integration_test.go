package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/audit"
	"github.com/fabian/skad/internal/brief"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/scanpush"
	sqlitestore "github.com/fabian/skad/internal/store/sqlite"
)

type evidenceRunner map[string][]byte

func (r evidenceRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + args[0]
	}
	if out, ok := r[key]; ok {
		return out, nil
	}
	return nil, errors.New("no disponible: " + key)
}

const evidenceMapping = `{
  "apache2": {"label":"Apache","sources":["apache2"],"units":["apache2"],"images":[],"ports":[80,443],"catalog":true}
}`

const evidenceCatalog = `{
  "snapshot":"2026-12-03",
  "products":[{"name":"apache2","source":"apache2","installed_version":"2.4.66-1","reviewed":1,"affecting":1}],
  "cves":[{"cve_id":"CVE-2026-0002","product":"apache2","severity":"ALTA","summary":"uno","fixed_version":"2.4.67-1","status":"afecta","source":"apache2"}]
}`

func evidenceRunnerBase(ssLine string) evidenceRunner {
	return evidenceRunner{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show":       []byte("Id=apache2.service\nExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }\n\n"),
		"dpkg-query -W":        []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S":        []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":             []byte(ssLine),
		"podman ps":            []byte(`[]`),
	}
}

func TestIntegracionEvidenciaFixtures(t *testing.T) {
	dir := t.TempDir()
	mappingPath := filepath.Join(dir, "mapping.json")
	catalogPath := filepath.Join(dir, "catalog.json")
	if err := os.WriteFile(mappingPath, []byte(evidenceMapping), 0o600); err != nil {
		t.Fatalf("mapping: %v", err)
	}
	if err := os.WriteFile(catalogPath, []byte(evidenceCatalog), 0o600); err != nil {
		t.Fatalf("catalog: %v", err)
	}
	local, err := sqlitestore.Open(filepath.Join(dir, "integration.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer local.Close()

	scan := func(at time.Time, runner evidenceRunner, keys exposure.KeySource) (*inventory.Bundle, error) {
		bundle, err := inventory.Load(context.Background(), inventory.Options{
			MappingPath: mappingPath, MappingExplicit: true,
			CatalogPath: catalogPath, CatalogExplicit: true,
			Distro: discovery.DistroDebian, Runner: runner,
			Saver: local, Exposure: &exposure.Options{Keys: keys, Runner: runner},
			Host: "host-integracion", AgentID: "agent-1", ScannedAt: at, SkadVersion: "3.0.0",
		})
		if err != nil {
			return nil, err
		}
		return bundle, nil
	}

	t1 := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	bundle1, err := scan(t1, evidenceRunnerBase("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"), exposure.NoKeys{})
	if err != nil {
		t.Fatalf("scan 1: %v", err)
	}
	defer bundle1.Close()
	estados1 := estadosDeEscaneo(t, local, bundle1.ScanID)
	if estados1["A.8.20"] != audit.EstadoNoCumple || estados1["A.8.5"] != audit.EstadoCumple ||
		estados1["A.8.8"] != audit.EstadoNoCumple {
		t.Fatalf("estados scan 1 = %+v", estados1)
	}

	home := filepath.Join(dir, "home-bob")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"),
		[]byte("ssh-ed25519 AAAAB3Nza bob@demo\n"), 0o600); err != nil {
		t.Fatalf("authorized_keys: %v", err)
	}
	t2 := t1.Add(time.Hour)
	bundle2, err := scan(t2, evidenceRunnerBase("LISTEN 0 511 127.0.0.1:80 0.0.0.0:*\n"),
		exposure.HomeKeys{Homes: []string{home}})
	if err != nil {
		t.Fatalf("scan 2: %v", err)
	}
	defer bundle2.Close()
	estados2 := estadosDeEscaneo(t, local, bundle2.ScanID)
	if estados2["A.8.20"] != audit.EstadoCumple || estados2["A.8.5"] != audit.EstadoSinDatos ||
		estados2["A.8.8"] != audit.EstadoNoCumple {
		t.Fatalf("estados scan 2 = %+v", estados2)
	}

	got2, err := local.Scan(context.Background(), bundle2.ScanID)
	if err != nil {
		t.Fatalf("Scan 2: %v", err)
	}
	emitibles := brief.Emitibles(got2.Evaluations)
	if len(emitibles) == 0 {
		t.Fatalf("sin evaluaciones emitibles: %+v", got2.Evaluations)
	}
	clave := emitibles[0].Clave
	ev, err := brief.Seleccionar(got2.Evaluations, clave)
	if err != nil {
		t.Fatalf("Seleccionar: %v", err)
	}
	control, _ := audit.ControlPorID(ev.ControlID)
	texto, err := brief.Render(brief.Entrada{Evaluacion: ev, Control: control, Observaciones: got2.Observations})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(texto, "Estado: "+string(ev.Estado)) {
		t.Fatalf("brief sin estado de la evaluación:\n%s", texto)
	}
	if rotura, err := local.VerificarCadena(context.Background()); err != nil || rotura != nil {
		t.Fatalf("cadena = %+v, err=%v", rotura, err)
	}

	outJSON, err := json.Marshal(bundle2.Output())
	if err != nil {
		t.Fatalf("marshal output: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(outJSON, &top); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	for _, prohibited := range []string{"observations", "evaluations", "version_skad"} {
		if _, exists := top[prohibited]; exists {
			t.Fatalf("inventory JSON incorporó %q", prohibited)
		}
	}
	if top["contract_version"] == nil || top["host"] == nil {
		t.Fatalf("inventory JSON perdió contrato: %s", string(outJSON))
	}

	payload := scanpush.BuildPayload(bundle2.Output(), nil)
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	for _, prohibited := range []string{"observations", "evaluations", "audit_"} {
		if bytes.Contains(payloadJSON, []byte(prohibited)) {
			t.Fatalf("payload de push incorporó %q: %s", prohibited, string(payloadJSON))
		}
	}
}

func estadosDeEscaneo(t *testing.T, local *sqlitestore.Store, scanID int64) map[string]audit.Estado {
	t.Helper()
	scan, err := local.Scan(context.Background(), scanID)
	if err != nil {
		t.Fatalf("Scan(%d): %v", scanID, err)
	}
	out := make(map[string]audit.Estado)
	for _, ev := range scan.Evaluations {
		out[ev.ControlID] = ev.Estado
	}
	return out
}
