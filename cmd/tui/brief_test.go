package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/fabian/skad/internal/audit"
	"github.com/fabian/skad/internal/store"
)

type briefFixtureKeys struct {
	noCumple string
	sinDatos string
	cumple   string
}

func guardarEscaneoEvidencia(t *testing.T, db string) (int64, briefFixtureKeys, string) {
	t.Helper()
	local, err := openStore(db)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer local.Close()
	at := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	obs, err := audit.NuevaObservacion("host-cli", at, "puertos", "ss -ltnH",
		"0.0.0.0:23 scope=todas", "1.2.3", 0)
	if err != nil {
		t.Fatalf("NuevaObservacion: %v", err)
	}
	obs = audit.EncadenarObservacion("", obs)
	scan := store.Scan{
		ScannedAt: at, VersionSkad: "1.2.3", Inventory: []byte(`{"host":"host-cli"}`),
		Observations: []audit.Observacion{obs},
		Evaluations: []audit.Evaluacion{
			{
				Host: "host-cli", EvaluadaEn: at, ControlID: "A.8.20",
				ReglaID: "A.8.20:exposicion-red", ReglaVersion: 1,
				CatalogoVersion: audit.CatalogoVersion, Estado: audit.EstadoNoCumple,
				Cobertura: audit.CoberturaParcial, EvidenciaHashes: []string{obs.Hash},
				DatosFaltantes: []string{"si el firewall bloquea el acceso externo"},
				Titulo:         "Telnet expuesto: telnetd", Sujeto: "exposure:telnet:telnetd",
			},
			{
				Host: "host-cli", EvaluadaEn: at, ControlID: "A.8.5",
				ReglaID: "A.8.5:ssh-sin-uso", ReglaVersion: 1,
				CatalogoVersion: audit.CatalogoVersion, Estado: audit.EstadoSinDatos,
				Cobertura: audit.CoberturaParcial, DatosFaltantes: []string{"fuente lastlog no disponible"},
				Titulo: "Acceso SSH sin uso sin datos", Sujeto: "ssh-acceso",
			},
			{
				Host: "host-cli", EvaluadaEn: at, ControlID: "A.8.20",
				ReglaID: "A.8.20:exposicion-red", ReglaVersion: 1,
				CatalogoVersion: audit.CatalogoVersion, Estado: audit.EstadoCumple,
				Cobertura: audit.CoberturaParcial, EvidenciaHashes: []string{obs.Hash},
				Titulo: "Exposición revisada", Sujeto: "puertos-cumple",
			},
		},
	}
	id, err := local.SaveScan(context.Background(), scan)
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	got, err := local.Scan(context.Background(), id)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	keys := briefFixtureKeys{}
	for _, ev := range got.Evaluations {
		switch ev.Estado {
		case audit.EstadoNoCumple:
			keys.noCumple = ev.Clave
		case audit.EstadoSinDatos:
			keys.sinDatos = ev.Clave
		case audit.EstadoCumple:
			keys.cumple = ev.Clave
		}
	}
	if keys.noCumple == "" || keys.sinDatos == "" || keys.cumple == "" {
		t.Fatalf("claves de fixture incompletas: %+v", keys)
	}
	return id, keys, db
}

func TestBriefCLI(t *testing.T) {
	db := filepath.Join(t.TempDir(), "brief.db")
	_, keys, _ := guardarEscaneoEvidencia(t, db)

	var out, errOut bytes.Buffer
	code := briefCommand([]string{"--db", db, "--list", "--json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("--list --json código = %d, stderr = %s", code, errOut.String())
	}
	var lista []map[string]any
	if err := json.Unmarshal(out.Bytes(), &lista); err != nil {
		t.Fatalf("JSON inválido: %v (%s)", err, out.String())
	}
	if len(lista) != 2 {
		t.Fatalf("listado = %d, quiero 2 emitibles: %s", len(lista), out.String())
	}
	for _, item := range lista {
		for _, field := range []string{"clave", "control_id", "estado", "evaluada_en"} {
			if _, ok := item[field]; !ok {
				t.Fatalf("item sin %q: %+v", field, item)
			}
		}
		if item["estado"] == string(audit.EstadoCumple) {
			t.Fatalf("listado incluyó cumple: %+v", item)
		}
	}

	out.Reset()
	errOut.Reset()
	code = briefCommand([]string{"--db", db, "--key", keys.noCumple}, &out, &errOut)
	if code != 0 {
		t.Fatalf("--key código = %d, stderr = %s", code, errOut.String())
	}
	if !strings.HasPrefix(out.String(), "## Hallazgo: ") {
		t.Fatalf("stdout no es solo brief Markdown: %q", out.String())
	}
	if !strings.Contains(out.String(), "Estado: no cumple") {
		t.Fatalf("brief sin estado:\n%s", out.String())
	}

	for _, clave := range []string{keys.cumple, "no-existe"} {
		out.Reset()
		errOut.Reset()
		code = briefCommand([]string{"--db", db, "--key", clave}, &out, &errOut)
		if code == 0 {
			t.Fatalf("--key %q código = 0, quiero distinto de cero", clave)
		}
		if out.Len() != 0 {
			t.Fatalf("--key %q emitió brief: %q", clave, out.String())
		}
	}

	out.Reset()
	errOut.Reset()
	code = briefCommand([]string{"--db", db, "--list"}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), keys.noCumple) {
		t.Fatalf("--list código = %d, salida = %q", code, out.String())
	}
}

func TestBriefVerifyCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "verify.db")
	_, _, _ = guardarEscaneoEvidencia(t, path)

	var out, errOut bytes.Buffer
	code := briefCommand([]string{"--db", path, "--verify"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("--verify sana código = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "cadena ok") {
		t.Fatalf("salida de verificación sana = %q", out.String())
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

	out.Reset()
	errOut.Reset()
	code = briefCommand([]string{"--db", path, "--verify"}, &out, &errOut)
	if code == 0 {
		t.Fatal("--verify con rotura salió 0")
	}
	if !strings.Contains(out.String(), "rotura") || !strings.Contains(strings.ToLower(out.String()), "hash") {
		t.Fatalf("salida de rotura = %q", out.String())
	}

	check, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer check.Close()
	var salida string
	if err := check.QueryRow(`SELECT salida FROM audit_observations WHERE id = 1`).Scan(&salida); err != nil {
		t.Fatalf("leer salida: %v", err)
	}
	if salida != "alterada" {
		t.Fatalf("la verificación modificó la observación: %q", salida)
	}
}
