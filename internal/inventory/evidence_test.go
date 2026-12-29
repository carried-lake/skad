package inventory

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/audit"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/priority"
	sqlitestore "github.com/fabian/skad/internal/store/sqlite"
)

func TestHechosYObservaciones(t *testing.T) {
	scannedAt := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	saver := &recordingSaver{}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
		Saver:       saver,
		Exposure:    &exposure.Options{},
		Host:        "host-demo",
		AgentID:     "agent-1",
		ScannedAt:   scannedAt,
		SkadVersion: "1.2.3",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()
	if len(saver.scans) != 1 {
		t.Fatalf("escaneos = %d", len(saver.scans))
	}

	scan := saver.scans[0]
	if scan.VersionSkad != "1.2.3" {
		t.Fatalf("versión del escaneo = %q", scan.VersionSkad)
	}
	if len(scan.Observations) < 3 {
		t.Fatalf("observaciones = %d: %+v", len(scan.Observations), scan.Observations)
	}
	chequeos := map[string]audit.Observacion{}
	for _, obs := range scan.Observations {
		if obs.Host != "host-demo" || obs.VersionSkad != "1.2.3" || obs.Hash == "" {
			t.Fatalf("observación incompleta: %+v", obs)
		}
		if !obs.CapturadaEn.Equal(scannedAt) {
			t.Fatalf("fecha de observación = %v", obs.CapturadaEn)
		}
		chequeos[obs.ChequeoID] = obs
	}
	if _, ok := chequeos[exposure.ChequeoPuertos]; !ok {
		t.Fatalf("falta observación de puertos: %+v", chequeos)
	}
	if _, ok := chequeos[exposure.ChequeoSSHLlaves]; !ok {
		t.Fatalf("falta observación de llaves: %+v", chequeos)
	}
	for id, obs := range chequeos {
		if id == exposure.ChequeoSSHLlaves && strings.Contains(obs.Salida, "ssh-rsa") {
			t.Fatalf("salida de llaves contiene material de clave: %q", obs.Salida)
		}
		if strings.Contains(obs.Salida, "CVE-2026-0002: uno") {
			t.Fatalf("observación usa presentación de CVE: %q", obs.Salida)
		}
	}

	estados := map[string]audit.Estado{}
	for _, ev := range scan.Evaluations {
		estados[ev.ControlID] = ev.Estado
		if ev.ReglaVersion != 1 || ev.CatalogoVersion != audit.CatalogoVersion {
			t.Fatalf("versiones de evaluación = %+v", ev)
		}
		if len(ev.EvidenciaHashes) == 0 {
			t.Fatalf("evaluación sin evidencia enlazada: %+v", ev)
		}
	}
	if estados["A.8.20"] != audit.EstadoNoCumple {
		t.Fatalf("A.8.20 = %q, quiero no cumple", estados["A.8.20"])
	}
	if estados["A.8.8"] != audit.EstadoNoCumple {
		t.Fatalf("A.8.8 = %q, quiero no cumple", estados["A.8.8"])
	}
	if estados["A.8.5"] != audit.EstadoCumple {
		t.Fatalf("A.8.5 = %q, quiero cumple (sin llaves)", estados["A.8.5"])
	}
}

func TestReglaNoLeeEvidencia(t *testing.T) {
	base := Bundle{
		Host:        "host-1",
		ScannedAt:   time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
		SkadVersion: "dev",
		Revision: exposure.Revision{
			Puertos: exposure.ChequeoEvidencia{
				ChequeoID: exposure.ChequeoPuertos, Metodo: "ss -ltnH",
				Salida: "0.0.0.0:80 scope=todas", Estado: exposure.EstadoCompleto,
			},
			SSHLlaves: exposure.ChequeoEvidencia{
				ChequeoID: exposure.ChequeoSSHLlaves, Metodo: "authorized_keys metadatos",
				Salida: "sin usuarios con llaves", Estado: exposure.EstadoCompleto,
			},
			SSHAccess: exposure.ChequeoEvidencia{
				ChequeoID: exposure.ChequeoSSHAcceso, Metodo: "no ejecutado",
				Salida: "sin llaves que revisar", Estado: exposure.EstadoCompleto,
			},
		},
		Findings: []exposure.Finding{{
			ID: "exposure:all-interfaces:apache2", Kind: exposure.KindAllInterfaces,
			Service: "apache2", Severity: "media",
		}},
		Candidates: []priority.Candidate{{
			Key: "cve:CVE-2026-0002:apache2", Kind: priority.KindCVE, Service: "apache2",
			CVEID: "CVE-2026-0002", InstalledVersion: "2.4.66-1", FixedVersion: "2.4.67-1",
			Status: "afecta", Source: "apache2", Severity: "ALTA",
			Evidence: "TEXTO-PRESENTACION-UNO",
		}},
	}

	_, evalsUno := buildAuditEvidence(&base)
	base.Candidates[0].Evidence = "TEXTO-PRESENTACION-DOS"
	obsDos, evalsDos := buildAuditEvidence(&base)

	estadoUno := estadosPorControl(evalsUno)
	estadoDos := estadosPorControl(evalsDos)
	if len(estadoUno) != len(estadoDos) {
		t.Fatalf("evaluaciones distintas: %v vs %v", estadoUno, estadoDos)
	}
	for control, estado := range estadoUno {
		if estadoDos[control] != estado {
			t.Fatalf("%s cambió por presentación: %q vs %q", control, estado, estadoDos[control])
		}
	}
	for _, obs := range obsDos {
		if strings.Contains(obs.Salida, "TEXTO-PRESENTACION") {
			t.Fatalf("observación leyó Evidence: %q", obs.Salida)
		}
	}
}

func estadosPorControl(evaluaciones []audit.Evaluacion) map[string]audit.Estado {
	out := make(map[string]audit.Estado)
	for _, ev := range evaluaciones {
		out[ev.ControlID] = ev.Estado
	}
	return out
}

func TestPipelinePersisteEvidencia(t *testing.T) {
	scannedAt := time.Date(2026, 12, 29, 12, 30, 0, 0, time.UTC)
	local, err := sqlitestore.Open(filepath.Join(t.TempDir(), "pipeline.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer local.Close()

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
		Saver:       local,
		Exposure:    &exposure.Options{},
		Host:        "host-pipeline",
		AgentID:     "agent-1",
		ScannedAt:   scannedAt,
		SkadVersion: "2.0.0",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()
	if !bundle.Saved || bundle.ScanID == 0 {
		t.Fatalf("escaneo no persistido: saved=%v id=%d", bundle.Saved, bundle.ScanID)
	}

	scan, err := local.Scan(context.Background(), bundle.ScanID)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if scan.VersionSkad != "2.0.0" || !scan.ScannedAt.Equal(scannedAt) {
		t.Fatalf("metadatos del escaneo = %q / %v", scan.VersionSkad, scan.ScannedAt)
	}
	if len(scan.Observations) == 0 || len(scan.Evaluations) == 0 {
		t.Fatalf("sin evidencia persistida: obs=%d evals=%d", len(scan.Observations), len(scan.Evaluations))
	}
	if scan.Observations[0].EscaneoID != bundle.ScanID || scan.Evaluations[0].EscaneoID != bundle.ScanID {
		t.Fatalf("evidencia sin scan_id enlazado: %+v / %+v", scan.Observations[0], scan.Evaluations[0])
	}
	if rotura, err := local.VerificarCadena(context.Background()); err != nil || rotura != nil {
		t.Fatalf("cadena del pipeline = %+v, err=%v", rotura, err)
	}
}
