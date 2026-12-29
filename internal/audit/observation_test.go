package audit

import (
	"strings"
	"testing"
	"time"
)

func TestObservacionCampos(t *testing.T) {
	captured := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	obs, err := NuevaObservacion("host-1", captured, "puertos", "ss -ltnH", "0.0.0.0:23\n", "1.2.3", 0)
	if err != nil {
		t.Fatalf("NuevaObservacion: %v", err)
	}
	if obs.Host != "host-1" || obs.ChequeoID != "puertos" || obs.Metodo != "ss -ltnH" {
		t.Fatalf("observación = %+v", obs)
	}
	if !obs.CapturadaEn.Equal(captured) {
		t.Fatalf("capturada_en = %v", obs.CapturadaEn)
	}
	if obs.VersionSkad != "1.2.3" || obs.PoliticaRedaccion != PoliticaRedaccion {
		t.Fatalf("versiones = %q / %q", obs.VersionSkad, obs.PoliticaRedaccion)
	}
	if obs.CodigoSalida != 0 || obs.Salida != "0.0.0.0:23\n" {
		t.Fatalf("salida = %+v", obs)
	}

	if _, err := NuevaObservacion("", captured, "puertos", "ss", "x", "dev", 0); err == nil {
		t.Fatal("host vacío debe fallar")
	}
	if _, err := NuevaObservacion("h", captured, "", "ss", "x", "dev", 0); err == nil {
		t.Fatal("chequeo vacío debe fallar")
	}
	if _, err := NuevaObservacion("h", captured, "puertos", "", "x", "dev", 0); err == nil {
		t.Fatal("método vacío debe fallar")
	}
	if _, err := NuevaObservacion("h", captured, "puertos", "ss", "x", "", 0); err == nil {
		t.Fatal("versión vacía debe fallar")
	}

	dev, err := NuevaObservacion("h", captured, "puertos", "ss", "x", "dev", 1)
	if err != nil || dev.VersionSkad != "dev" || dev.CodigoSalida != 1 {
		t.Fatalf("dev = %+v, err = %v", dev, err)
	}
}

func TestObservacionTruncado(t *testing.T) {
	captured := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	large := strings.Repeat("x", MaxSalidaBytes*2)
	obs, err := NuevaObservacion("h", captured, "puertos", "ss", large, "dev", 0)
	if err != nil {
		t.Fatalf("NuevaObservacion: %v", err)
	}
	if len(obs.Salida) > MaxSalidaBytes {
		t.Fatalf("salida = %d bytes, quiero <= %d", len(obs.Salida), MaxSalidaBytes)
	}
	if !strings.Contains(obs.Salida, MarcaRecorte) {
		t.Fatalf("salida sin marca de recorte: %q", obs.Salida[len(obs.Salida)-40:])
	}

	var lines []string
	for i := 0; i < MaxSalidaLineas+10; i++ {
		lines = append(lines, "linea")
	}
	byLines, err := NuevaObservacion("h", captured, "puertos", "ss", strings.Join(lines, "\n"), "dev", 0)
	if err != nil {
		t.Fatalf("NuevaObservacion: %v", err)
	}
	if !strings.Contains(byLines.Salida, MarcaRecorte) {
		t.Fatalf("salida por líneas sin marca: %q", byLines.Salida)
	}
	if strings.Count(byLines.Salida, "linea") != MaxSalidaLineas {
		t.Fatalf("líneas conservadas = %d, quiero %d", strings.Count(byLines.Salida, "linea"), MaxSalidaLineas)
	}
}
