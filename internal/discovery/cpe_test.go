package discovery

import "testing"

func TestMappingCargaCPE(t *testing.T) {
	mapping, err := LoadMapping("../../demo/mapping.json")
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}

	apache, ok := mapping.Product("apache2")
	if !ok {
		t.Fatal("apache2 no está en el mapping de la demo")
	}
	if apache.CPE == nil || apache.CPE.Vendor != "apache" || apache.CPE.Product != "http_server" {
		t.Fatalf("cpe apache2 = %+v, quiero apache/http_server", apache.CPE)
	}

	nginx, ok := mapping.Product("nginx")
	if !ok {
		t.Fatal("nginx no está en el mapping de la demo")
	}
	if nginx.CPE == nil || nginx.CPE.Vendor != "nginx" || nginx.CPE.Product != "nginx" {
		t.Fatalf("cpe nginx = %+v, quiero nginx/nginx", nginx.CPE)
	}

	sinCPE, err := LoadMapping(writeMapping(t, `{
  "sin-cpe": {"label": "Sin CPE", "sources": [], "units": ["sin-cpe"], "images": [], "ports": [], "catalog": false}
}`))
	if err != nil {
		t.Fatalf("LoadMapping sin cpe: %v", err)
	}
	producto, ok := sinCPE.Product("sin-cpe")
	if !ok {
		t.Fatal("sin-cpe no cargó")
	}
	if producto.CPE != nil {
		t.Fatalf("cpe = %+v, quiero nil cuando el mapping no lo declara", producto.CPE)
	}
}
