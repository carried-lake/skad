package discovery

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestServiceSource(t *testing.T) {
	mapping, err := LoadMapping(writeMapping(t, testMapping))
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	runner := fixtureRunner(t,
		`[{"unit":"apache2.service","description":"Apache"}]`,
		"Id=apache2.service\nExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }\n\n",
		"apache2-bin\tapache2\t2.4.71-1\n",
		"apache2-bin: /usr/sbin/apache2\n",
		"",
		"[]",
	)
	selection := Selection{
		Family:  FamilyDebian,
		Backend: DpkgBackend{},
		Release: ParseRelease([]byte("ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n")),
	}
	inv, err := DiscoverWith(context.Background(), runner, mapping, selection)
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	if inv.Ecosystem != "Debian:13" {
		t.Fatalf("ecosistema = %q", inv.Ecosystem)
	}
	if len(inv.Services) != 1 {
		t.Fatalf("servicios = %+v", inv.Services)
	}
	if got := inv.Services[0].SourcePackage; got != "apache2" {
		t.Fatalf("paquete fuente = %q, quiero apache2", got)
	}

	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{"source_package", "ecosystem"} {
		if strings.Contains(string(raw), `"`+key+`"`) {
			t.Fatalf("el contrato JSON incluyó %q: %s", key, raw)
		}
	}
}

func TestServiceSourceArch(t *testing.T) {
	mapping, err := LoadMapping(writeMapping(t, `{
	  "apache2": {"label": "Apache", "sources": ["apache"], "units": ["httpd"], "images": [], "ports": [80], "catalog": true}
	}`))
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && hasArg(args, "list-units"):
			return []byte(`[{"unit":"httpd.service","description":"Apache"}]`), nil
		case name == "systemctl" && hasArg(args, "show"):
			return []byte("Id=httpd.service\nExecStart={ path=/usr/bin/httpd ; argv[]=/usr/bin/httpd -DFOREGROUND ; }\n\n"), nil
		case name == "pacman" && hasArg(args, "-Q"):
			return []byte("apache 2.4.62-1\n"), nil
		case name == "pacman" && hasArg(args, "-Qo"):
			return []byte("/usr/bin/httpd is owned by apache 2.4.62-1\n"), nil
		case name == "ss":
			return []byte(""), nil
		case name == "podman":
			return []byte("[]"), nil
		default:
			return nil, nil
		}
	}}
	selection := Selection{Family: FamilyArch, Backend: PacmanBackend{}}
	inv, err := DiscoverWith(context.Background(), runner, mapping, selection)
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	if len(inv.Services) != 1 || inv.Services[0].SourcePackage != "apache" {
		t.Fatalf("servicios = %+v", inv.Services)
	}
	if inv.Ecosystem != "" {
		t.Fatalf("Arch no debe tener ecosistema OSV: %q", inv.Ecosystem)
	}
}
