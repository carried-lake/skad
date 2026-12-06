package discovery

import "testing"

const cpeMapping = `{
  "apache2": {"label": "Apache", "sources": ["apache2"], "units": ["apache2"], "images": [], "ports": [80], "catalog": true,
    "cpe": {"vendor": "apache", "product": "http_server"}},
  "nginx": {"label": "nginx", "sources": ["nginx"], "units": ["nginx"], "images": ["nginx"], "ports": [80], "catalog": false,
    "cpe": {"vendor": "nginx", "product": "nginx"}}
}`

func TestResolveUnitExponeCPE(t *testing.T) {
	mapping, err := LoadMapping(writeMapping(t, cpeMapping))
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}

	unit := resolveUnit(Unit{Name: "apache2.service"}, mapping, nil, map[string]string{}, nil, nil)
	if unit.CPE == nil || unit.CPE.Vendor != "apache" || unit.CPE.Product != "http_server" {
		t.Fatalf("cpe de unidad = %+v, quiero apache/http_server", unit.CPE)
	}

	container := resolveContainer(Container{Name: "web", Repo: "nginx", Image: "nginx:1.27", Tag: "1.27"}, mapping, nil)
	if container.CPE == nil || container.CPE.Vendor != "nginx" || container.CPE.Product != "nginx" {
		t.Fatalf("cpe de contenedor = %+v, quiero nginx/nginx", container.CPE)
	}
}
