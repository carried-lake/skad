package handlers

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPingAssetsSincronizadosConDocs(t *testing.T) {
	nombres := []string{
		"ping-isotipo.svg", "ping-al-dia.svg", "ping-tranquilo.svg",
		"ping-alerta.svg", "ping-escaneando.svg",
	}
	for _, nombre := range nombres {
		origen, err := os.ReadFile(filepath.Join("..", "..", "docs", "brand", nombre))
		if err != nil {
			t.Fatalf("leer docs/brand/%s: %v", nombre, err)
		}
		copia, err := os.ReadFile(filepath.Join("static", "ping", nombre))
		if err != nil {
			t.Fatalf("leer copia embebida %s: %v", nombre, err)
		}
		if !bytes.Equal(origen, copia) {
			t.Fatalf("%s diverge de docs/brand", nombre)
		}
	}
}
