package discovery

import (
	"strings"
	"testing"
)

func TestParseMappingSinArchivo(t *testing.T) {
	raw := []byte(`{
  "apache2": {
    "label": "Apache HTTP Server",
    "sources": ["apache2"],
    "units": ["apache2"],
    "catalog": true
  }
}`)

	mapping, err := ParseMapping(raw, "embebido")
	if err != nil {
		t.Fatalf("ParseMapping: %v", err)
	}
	product, ok := mapping.ProductByUnit("apache2.service")
	if !ok || product.Key != "apache2" {
		t.Fatalf("producto = %+v, ok = %v", product, ok)
	}
}

func TestParseMappingInvalidoNombraElOrigen(t *testing.T) {
	if _, err := ParseMapping([]byte("{"), "mapping.default.json"); err == nil {
		t.Fatal("esperaba error de JSON")
	} else if !strings.Contains(err.Error(), "mapping.default.json") {
		t.Fatalf("el error no nombra el origen: %v", err)
	}
}
