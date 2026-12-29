package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/fabian/skad/internal/audit"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/store/sqlite"
)

func testObs(t *testing.T, host, body, version string, at time.Time) audit.Observacion {
	t.Helper()
	obs, err := audit.NuevaObservacion(host, at, "puertos", "ss -ltnH", body, version, 0)
	if err != nil {
		t.Fatalf("NuevaObservacion: %v", err)
	}
	return obs
}

func testEval(t *testing.T, host string, at time.Time) audit.Evaluacion {
	t.Helper()
	return audit.Evaluacion{
		Host: host, EvaluadaEn: at, ControlID: "A.8.20",
		ReglaID: "A.8.20:exposicion-red", ReglaVersion: 1,
		CatalogoVersion: audit.CatalogoVersion, Estado: audit.EstadoNoCumple,
		Cobertura: audit.CoberturaParcial, EvidenciaHashes: []string{"hash-obs"},
		DatosFaltantes: []string{"firewall"}, Titulo: "Servicio expuesto", Sujeto: "puertos",
	}
}

func TestMigracionEvidenciaIdempotente(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vieja.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scanned_at TEXT NOT NULL,
		inventory_json BLOB NOT NULL
	)`); err != nil {
		t.Fatalf("crear tabla vieja: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO scans (scanned_at, inventory_json) VALUES (?, ?)`,
		"2026-12-01T00:00:00Z", `{}`); err != nil {
		t.Fatalf("insertar fila vieja: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("cerrar vieja: %v", err)
	}

	for i := 0; i < 2; i++ {
		s, err := sqlite.Open(path)
		if err != nil {
			t.Fatalf("Open %d: %v", i+1, err)
		}
		if latest, err := s.LatestScan(context.Background()); err != nil || latest.ID == 0 {
			t.Fatalf("LatestScan tras migración = %+v, err=%v", latest, err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close %d: %v", i+1, err)
		}
	}

	check, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer check.Close()
	for _, table := range []string{"audit_observations", "audit_evaluations"} {
		var name string
		if err := check.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name); err != nil {
			t.Fatalf("tabla %s ausente: %v", table, err)
		}
	}
	rows, err := check.Query(`PRAGMA table_info(scans)`)
	if err != nil {
		t.Fatalf("table_info: %v", err)
	}
	defer rows.Close()
	hasVersion := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("scan columnas: %v", err)
		}
		if name == "version_skad" {
			hasVersion = true
		}
	}
	if !hasVersion {
		t.Fatal("falta columna scans.version_skad")
	}
}

func TestSaveScanEvidenciaAtomica(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)

	obs1 := testObs(t, "host-1", "0.0.0.0:23 scope=todas", "1.0.0", at)
	obs2 := testObs(t, "host-1", "0.0.0.0:80 scope=todas", "1.0.0", at.Add(time.Second))
	eval := testEval(t, "host-1", at)
	scan := store.Scan{
		ScannedAt: at, VersionSkad: "1.0.0", Inventory: []byte(`{"host":"host-1"}`),
		Observations: []audit.Observacion{obs1, obs2},
		Evaluations:  []audit.Evaluacion{eval},
	}
	id, err := s.SaveScan(ctx, scan)
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	got, err := s.Scan(ctx, id)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if got.VersionSkad != "1.0.0" || len(got.Observations) != 2 || len(got.Evaluations) != 1 {
		t.Fatalf("scan = %+v", got)
	}
	if got.Observations[0].Hash == "" || got.Observations[1].HashAnterior != got.Observations[0].Hash {
		t.Fatalf("cadena de observaciones = %+v", got.Observations)
	}
	ev := got.Evaluations[0]
	if ev.EscaneoID != id || ev.Clave != audit.ClaveEvaluacion(id, ev.ReglaID, ev.Sujeto) {
		t.Fatalf("evaluación sin enlace al escaneo: %+v", ev)
	}
	if ev.HashAnterior != got.Observations[1].Hash || ev.Hash == "" {
		t.Fatalf("evaluación sin encadenar: %+v", ev)
	}
	if rotura, err := s.VerificarCadena(ctx); err != nil || rotura != nil {
		t.Fatalf("cadena sana reportó %+v, err=%v", rotura, err)
	}

	// Una observación inválida aborta el escaneo completo.
	bad := scan
	bad.Observations = []audit.Observacion{{Host: ""}}
	if _, err := s.SaveScan(ctx, bad); err == nil {
		t.Fatal("SaveScan debía fallar con observación inválida")
	}
	latest, err := s.LatestScan(ctx)
	if err != nil {
		t.Fatalf("LatestScan: %v", err)
	}
	if latest.ID != id {
		t.Fatalf("el lote fallido dejó otro escaneo: %d", latest.ID)
	}
}

func TestEvidenciaInmutable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inmutable.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ctx := context.Background()
	at := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
	id, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: at, VersionSkad: "1.0.0", Inventory: []byte(`{}`),
		Observations: []audit.Observacion{testObs(t, "h", "x", "1.0.0", at)},
		Evaluations:  []audit.Evaluacion{testEval(t, "h", at)},
	})
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	if id == 0 {
		t.Fatal("id 0")
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	if _, err := raw.Exec(`UPDATE audit_observations SET salida = 'alterada'`); err == nil {
		t.Fatal("UPDATE debía fallar")
	}
	if _, err := raw.Exec(`DELETE FROM audit_observations`); err == nil {
		t.Fatal("DELETE debía fallar")
	}
	if _, err := raw.Exec(`UPDATE audit_evaluations SET estado = 'cumple'`); err == nil {
		t.Fatal("UPDATE de evaluación debía fallar")
	}
	if _, err := raw.Exec(`DELETE FROM audit_evaluations`); err == nil {
		t.Fatal("DELETE de evaluación debía fallar")
	}
	raw.Close()
	got, err := s.Scan(ctx, id)
	if err != nil || len(got.Observations) != 1 || got.Observations[0].Salida != "x" {
		t.Fatalf("registro alterado: %+v, err=%v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestHistorialEvidenciaDosEscaneos(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	t1 := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)

	id1, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: t1, VersionSkad: "1.0.0", Inventory: []byte(`{"n":1}`),
		Observations: []audit.Observacion{testObs(t, "host", "uno", "1.0.0", t1)},
		Evaluations:  []audit.Evaluacion{testEval(t, "host", t1)},
	})
	if err != nil {
		t.Fatalf("SaveScan 1: %v", err)
	}
	id2, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: t2, VersionSkad: "1.1.0", Inventory: []byte(`{"n":2}`),
		Observations: []audit.Observacion{testObs(t, "host", "dos", "1.1.0", t2)},
		Evaluations:  []audit.Evaluacion{testEval(t, "host", t2)},
	})
	if err != nil {
		t.Fatalf("SaveScan 2: %v", err)
	}

	uno, err := s.Scan(ctx, id1)
	if err != nil || len(uno.Observations) != 1 || uno.Observations[0].EscaneoID != id1 {
		t.Fatalf("scan 1 = %+v, err=%v", uno, err)
	}
	dos, err := s.Scan(ctx, id2)
	if err != nil || len(dos.Observations) != 1 || dos.Observations[0].EscaneoID != id2 {
		t.Fatalf("scan 2 = %+v, err=%v", dos, err)
	}
	obs, evals, err := s.EvidenciasPorFecha(ctx, t2, t2)
	if err != nil {
		t.Fatalf("EvidenciasPorFecha: %v", err)
	}
	if len(obs) != 1 || obs[0].Salida != "dos" || len(evals) != 1 {
		t.Fatalf("evidencia por fecha = %d/%d", len(obs), len(evals))
	}
	if rotura, err := s.VerificarCadena(ctx); err != nil || rotura != nil {
		t.Fatalf("cadena sana = %+v, err=%v", rotura, err)
	}
}

func TestVerificarCadenaStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cadena.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ctx := context.Background()
	at := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
	id, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: at, VersionSkad: "1.0.0", Inventory: []byte(`{}`),
		Observations: []audit.Observacion{
			testObs(t, "h", "uno", "1.0.0", at),
			testObs(t, "h", "dos", "1.0.0", at),
		},
		Evaluations: []audit.Evaluacion{testEval(t, "h", at)},
	})
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	if _, err := raw.Exec(`DROP TRIGGER audit_observations_no_update`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := raw.Exec(`UPDATE audit_observations SET salida = 'alterada' WHERE id = 1`); err != nil {
		t.Fatalf("alterar: %v", err)
	}
	raw.Close()

	s, err = sqlite.Open(path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer s.Close()
	rotura, err := s.VerificarCadena(ctx)
	if err != nil {
		t.Fatalf("VerificarCadena: %v", err)
	}
	if rotura == nil || rotura.ID == 0 || !strings.Contains(rotura.Motivo, "hash") {
		t.Fatalf("rotura = %+v", rotura)
	}
	got, err := s.Scan(ctx, id)
	if err != nil || got.Observations[0].Salida != "alterada" {
		t.Fatalf("verificación mutó o no leyó: %+v, err=%v", got, err)
	}
}
