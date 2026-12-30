//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/triage"
)

func TestActividadRecienteIntegracion(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	const host = "it-actividad"
	prepararHost(t, pool, host)
	store := New(pool)

	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	entradas := []triage.Entry{{Key: "k1", State: triage.Mitigado, Note: "ok", UpdatedAt: at}}
	payload := payloadHist(host, at, &entradas)
	payload.Services = []ingest.Service{servicio("nginx", "nginx", "nginx")}
	if _, err := store.IngestScan(ctx, payload); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}

	actividad, err := store.ActividadReciente(ctx, 10)
	if err != nil {
		t.Fatalf("ActividadReciente: %v", err)
	}
	var vioScan, vioTriaje bool
	for _, item := range actividad {
		if item.Host != host {
			continue
		}
		if item.Tipo == ingest.ActividadScan {
			vioScan = true
			if item.Servicios != 1 || item.Mapeados != 1 {
				t.Fatalf("scan = %+v", item)
			}
		}
		if item.Tipo == ingest.ActividadTriaje {
			vioTriaje = true
			if item.Clave != "k1" || item.EstadoAnterior != "" ||
				item.EstadoNuevo != "mitigado" || item.Nota != "ok" {
				t.Fatalf("triaje = %+v", item)
			}
		}
	}
	if !vioScan || !vioTriaje {
		t.Fatalf("actividad = %+v, quiero scan y triaje de %s", actividad, host)
	}
}
