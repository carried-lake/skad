package inventory

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedMappingIgualAlDemo(t *testing.T) {
	demo, err := os.ReadFile(filepath.Join("..", "..", "demo", "mapping.json"))
	if err != nil {
		t.Fatalf("leer demo/mapping.json: %v", err)
	}
	if !bytes.Equal(EmbeddedMapping, demo) {
		t.Fatal("el mapping embebido difiere de demo/mapping.json")
	}
}
