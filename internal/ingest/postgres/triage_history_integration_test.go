//go:build integration

package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/triage"
	"github.com/jackc/pgx/v5/pgxpool"
)

type filaHistorial struct {
	Host       string
	Key        string
	FromState  sql.NullString
	ToState    string
	Note       string
	ChangedAt  time.Time
	ReceivedAt time.Time
}

func historialHost(t *testing.T, pool *pgxpool.Pool, host string) []filaHistorial {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT host, key, from_state, to_state, note, changed_at, received_at
		FROM triage_history
		WHERE host = $1
		ORDER BY id`, host)
	if err != nil {
		t.Fatalf("leer historial de %s: %v", host, err)
	}
	defer rows.Close()

	filas := make([]filaHistorial, 0)
	for rows.Next() {
		var fila filaHistorial
		if err := rows.Scan(&fila.Host, &fila.Key, &fila.FromState, &fila.ToState,
			&fila.Note, &fila.ChangedAt, &fila.ReceivedAt); err != nil {
			t.Fatalf("leer fila de historial: %v", err)
		}
		filas = append(filas, fila)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("recorrer historial: %v", err)
	}
	return filas
}

func payloadHist(host string, scanned time.Time, entries *[]triage.Entry) ingest.Payload {
	payload := scanPayload(host, scanned)
	payload.Findings = []ingest.Finding{}
	payload.Triage = entries
	return payload
}

func TestHistorialTriage(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	store := New(pool)

	t.Run("alta cambio e identico", func(t *testing.T) {
		const host = "it-hist-cambios"
		prepararHost(t, pool, host)
		altaA := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		altaB := time.Date(2026, 12, 30, 12, 1, 0, 0, time.UTC)
		inicial := []triage.Entry{
			{Key: "kA", State: triage.EnRevision, Note: "rev", UpdatedAt: altaA},
			{Key: "kB", State: triage.Nuevo, Note: "", UpdatedAt: altaB},
		}
		if _, err := store.IngestScan(ctx, payloadHist(host, hora(6, 12), &inicial)); err != nil {
			t.Fatalf("ingesta inicial: %v", err)
		}
		filas := historialHost(t, pool, host)
		if len(filas) != 2 {
			t.Fatalf("historial inicial = %+v, quiero 2 altas", filas)
		}
		if filas[0].Key != "kA" || filas[0].FromState.Valid ||
			filas[0].ToState != string(triage.EnRevision) || filas[0].Note != "rev" ||
			!filas[0].ChangedAt.Equal(altaA) || filas[0].ReceivedAt.IsZero() {
			t.Fatalf("fila alta A = %+v", filas[0])
		}
		if filas[1].Key != "kB" || filas[1].FromState.Valid ||
			filas[1].ToState != string(triage.Nuevo) {
			t.Fatalf("fila alta B = %+v", filas[1])
		}

		// Snapshot idéntico con otro scanned_at y otro updated_at no agrega filas.
		identico := []triage.Entry{
			{Key: "kA", State: triage.EnRevision, Note: "rev", UpdatedAt: altaA.Add(time.Hour)},
			{Key: "kB", State: triage.Nuevo, Note: "", UpdatedAt: altaB.Add(time.Hour)},
		}
		if _, err := store.IngestScan(ctx, payloadHist(host, hora(6, 13), &identico)); err != nil {
			t.Fatalf("ingesta idéntica: %v", err)
		}
		if filas := historialHost(t, pool, host); len(filas) != 2 {
			t.Fatalf("historial tras idéntico = %d, quiero 2", len(filas))
		}

		// Cambia kA de estado y nota; kB permanece igual.
		cambioA := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
		cambiada := []triage.Entry{
			{Key: "kA", State: triage.Mitigado, Note: "parche pendiente", UpdatedAt: cambioA},
			{Key: "kB", State: triage.Nuevo, Note: "", UpdatedAt: altaB},
		}
		if _, err := store.IngestScan(ctx, payloadHist(host, hora(6, 14), &cambiada)); err != nil {
			t.Fatalf("ingesta cambio: %v", err)
		}
		filas = historialHost(t, pool, host)
		if len(filas) != 3 {
			t.Fatalf("historial tras cambio = %+v, quiero 3", filas)
		}
		ultima := filas[2]
		if ultima.Key != "kA" || !ultima.FromState.Valid ||
			ultima.FromState.String != string(triage.EnRevision) ||
			ultima.ToState != string(triage.Mitigado) ||
			ultima.Note != "parche pendiente" || !ultima.ChangedAt.Equal(cambioA) {
			t.Fatalf("ultima fila = %+v", ultima)
		}
	})

	t.Run("payload sin triage conserva historia", func(t *testing.T) {
		const host = "it-hist-sin-triage"
		prepararHost(t, pool, host)
		entradas := []triage.Entry{{
			Key: "k1", State: triage.Mitigado, Note: "nota",
			UpdatedAt: time.Date(2026, 12, 30, 13, 0, 0, 0, time.UTC),
		}}
		if _, err := store.IngestScan(ctx, payloadHist(host, hora(6, 12), &entradas)); err != nil {
			t.Fatalf("ingesta con triage: %v", err)
		}
		if _, err := store.IngestScan(ctx, payloadHist(host, hora(6, 13), nil)); err != nil {
			t.Fatalf("ingesta sin triage: %v", err)
		}
		if filas := historialHost(t, pool, host); len(filas) != 1 {
			t.Fatalf("historial = %+v, quiero 1", filas)
		}
		estado, err := store.TriageHost(ctx, host)
		if err != nil || estado["k1"].State != triage.Mitigado {
			t.Fatalf("triage = %+v, err = %v", estado, err)
		}
	})

	t.Run("clave eliminada no deja fila", func(t *testing.T) {
		const host = "it-hist-elimina"
		prepararHost(t, pool, host)
		at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		primero := []triage.Entry{
			{Key: "kA", State: triage.Nuevo, UpdatedAt: at},
			{Key: "kB", State: triage.EnRevision, UpdatedAt: at},
		}
		if _, err := store.IngestScan(ctx, payloadHist(host, hora(6, 12), &primero)); err != nil {
			t.Fatalf("ingesta inicial: %v", err)
		}
		segundo := []triage.Entry{{Key: "kA", State: triage.Nuevo, UpdatedAt: at}}
		if _, err := store.IngestScan(ctx, payloadHist(host, hora(6, 13), &segundo)); err != nil {
			t.Fatalf("ingesta sin kB: %v", err)
		}
		if filas := historialHost(t, pool, host); len(filas) != 2 {
			t.Fatalf("historial = %+v, quiero 2 altas sin fila de borrado", filas)
		}
		estado, err := store.TriageHost(ctx, host)
		if err != nil || len(estado) != 1 || estado["kA"].State != triage.Nuevo {
			t.Fatalf("triage = %+v, err = %v", estado, err)
		}
	})

	t.Run("rollback no deja historia", func(t *testing.T) {
		const host = "it-hist-rollback"
		const viejo = "it-hist-rollback-viejo"
		prepararHost(t, pool, host)
		prepararHost(t, pool, viejo)
		at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		primero := scanPayload(host, hora(6, 12), servicio("nginx", "nginx", "nginx"))
		primero.Findings = []ingest.Finding{}
		inicial := []triage.Entry{{Key: "k1", State: triage.Nuevo, UpdatedAt: at}}
		primero.Triage = &inicial
		if _, err := store.IngestScan(ctx, primero); err != nil {
			t.Fatalf("ingesta inicial: %v", err)
		}
		if _, err := pool.Exec(ctx, `
			UPDATE watchlist_items SET host = $1 WHERE host = $2`, viejo, host); err != nil {
			t.Fatalf("mover item: %v", err)
		}
		segundo := scanPayload(host, hora(6, 13), servicio("nginx", "nginx", "nginx"))
		segundo.Findings = []ingest.Finding{}
		cambio := []triage.Entry{{Key: "k1", State: triage.Mitigado, UpdatedAt: at.Add(time.Hour)}}
		segundo.Triage = &cambio
		if _, err := store.IngestScan(ctx, segundo); err == nil {
			t.Fatal("la ingesta debía fallar por la etiqueta ocupada")
		}
		filas := historialHost(t, pool, host)
		if len(filas) != 1 || filas[0].ToState != string(triage.Nuevo) {
			t.Fatalf("historial tras rollback = %+v", filas)
		}
		estado, err := store.TriageHost(ctx, host)
		if err != nil || estado["k1"].State != triage.Nuevo {
			t.Fatalf("triage tras rollback = %+v, err = %v", estado, err)
		}
	})

	t.Run("hosts aislados", func(t *testing.T) {
		const hostA = "it-hist-host-a"
		const hostB = "it-hist-host-b"
		prepararHost(t, pool, hostA)
		prepararHost(t, pool, hostB)
		at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		entriesA := []triage.Entry{{Key: "misma", State: triage.Mitigado, Note: "a", UpdatedAt: at}}
		entriesB := []triage.Entry{{Key: "misma", State: triage.RiesgoAceptado, Note: "b", UpdatedAt: at}}
		if _, err := store.IngestScan(ctx, payloadHist(hostA, hora(6, 12), &entriesA)); err != nil {
			t.Fatalf("ingesta A: %v", err)
		}
		if _, err := store.IngestScan(ctx, payloadHist(hostB, hora(6, 12), &entriesB)); err != nil {
			t.Fatalf("ingesta B: %v", err)
		}
		filasA := historialHost(t, pool, hostA)
		filasB := historialHost(t, pool, hostB)
		if len(filasA) != 1 || filasA[0].Host != hostA || filasA[0].Note != "a" {
			t.Fatalf("historial A = %+v", filasA)
		}
		if len(filasB) != 1 || filasB[0].Host != hostB || filasB[0].Note != "b" {
			t.Fatalf("historial B = %+v", filasB)
		}
	})
}
