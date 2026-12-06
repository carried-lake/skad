package discovery

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func archRunner(list, show, packages, owners, sockets string) *fakeRunner {
	return &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && len(args) > 0 && args[0] == "list-units":
			return []byte(list), nil
		case name == "systemctl" && len(args) > 0 && args[0] == "show":
			return []byte(show), nil
		case name == "pacman" && len(args) > 0 && args[0] == "-Q":
			return []byte(packages), nil
		case name == "pacman" && len(args) > 0 && args[0] == "-Qo":
			return []byte(owners), nil
		case name == "ss":
			return []byte(sockets), nil
		case name == "podman":
			return []byte(`[]`), nil
		default:
			return nil, nil
		}
	}}
}

func discoverArch(t *testing.T, runner Runner) *Inventory {
	t.Helper()
	mapping, err := LoadMapping("../../demo/mapping.json")
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	selection := Selection{Family: FamilyArch, Backend: PacmanBackend{}, Source: SourceOSRelease}
	inv, err := DiscoverWith(context.Background(), runner, mapping, selection)
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	return inv
}

func TestDiscoverArchResuelveServicios(t *testing.T) {
	inv := discoverArch(t, archRunner(
		`[{"unit":"httpd.service","description":"Apache"},{"unit":"sshd.service","description":"SSH"}]`,
		`ExecStart={ path=/usr/bin/httpd ; argv[]=/usr/bin/httpd -DFOREGROUND ; ignore_errors=no }
Id=httpd.service

ExecStart={ path=/usr/bin/sshd ; argv[]=/usr/bin/sshd -D ; ignore_errors=no }
Id=sshd.service
`,
		"apache 2.4.62-1\nopenssh 10.6p2-1.1\n",
		"/usr/bin/httpd is owned by apache 2.4.62-1\n/usr/bin/sshd is owned by openssh 10.6p2-1.1\n",
		"LISTEN 0 511 *:80 *:*\nLISTEN 0 511 *:22 *:*\n"))

	if inv.Distro != FamilyArch || inv.PackageBackend != "pacman" {
		t.Fatalf("distro/backend = %q/%q", inv.Distro, inv.PackageBackend)
	}
	if len(inv.Services) != 2 {
		t.Fatalf("servicios = %+v", inv.Services)
	}
}

func TestArchApacheResuelveApache2(t *testing.T) {
	inv := discoverArch(t, archRunner(
		`[{"unit":"httpd.service","description":"Apache"}]`,
		`ExecStart={ path=/usr/bin/httpd ; argv[]=/usr/bin/httpd -DFOREGROUND ; ignore_errors=no }
Id=httpd.service
`,
		"apache 2.4.62-1\n",
		"/usr/bin/httpd is owned by apache 2.4.62-1\n",
		"LISTEN 0 511 *:80 *:*\nLISTEN 0 511 *:443 *:*\n"))

	if len(inv.Services) != 1 {
		t.Fatalf("servicios = %+v", inv.Services)
	}
	apache := inv.Services[0]
	if apache.Product != "apache2" || apache.Version != "2.4.62-1" {
		t.Fatalf("apache = %+v", apache)
	}
	if want := []int{80, 443}; !reflect.DeepEqual(apache.Ports, want) {
		t.Fatalf("puertos = %v, quiero %v", apache.Ports, want)
	}
}

func TestArchSSHResuelveOpenSSH(t *testing.T) {
	inv := discoverArch(t, archRunner(
		`[{"unit":"sshd.service","description":"SSH"}]`,
		`ExecStart={ path=/usr/bin/sshd ; argv[]=/usr/bin/sshd -D ; ignore_errors=no }
Id=sshd.service
`,
		"openssh 10.6p2-1.1\n",
		"/usr/bin/sshd is owned by openssh 10.6p2-1.1\n",
		"LISTEN 0 511 *:22 *:*\n"))

	if len(inv.Services) != 1 || inv.Services[0].Product != "openssh" {
		t.Fatalf("servicios = %+v", inv.Services)
	}
}

func TestArchSambaResuelveSamba(t *testing.T) {
	inv := discoverArch(t, archRunner(
		`[{"unit":"smbd.service","description":"Samba"}]`,
		`ExecStart={ path=/usr/bin/smbd ; argv[]=/usr/bin/smbd --foreground ; ignore_errors=no }
Id=smbd.service
`,
		"samba 4.22.3-1\n",
		"/usr/bin/smbd is owned by samba 4.22.3-1\n",
		"LISTEN 0 50 *:445 *:*\n"))

	if len(inv.Services) != 1 || inv.Services[0].Product != "samba" {
		t.Fatalf("servicios = %+v", inv.Services)
	}
}

func TestArchUnidadSinMapping(t *testing.T) {
	inv := discoverArch(t, archRunner(
		`[{"unit":"foo.service","description":"Foo"}]`,
		`ExecStart={ path=/usr/bin/foo ; argv[]=/usr/bin/foo ; ignore_errors=no }
Id=foo.service
`,
		"foo 1.0.0-1\n",
		"/usr/bin/foo is owned by foo 1.0.0-1\n",
		""))

	if len(inv.Services) != 0 {
		t.Fatalf("servicios mapeados = %+v, quiero ninguno", inv.Services)
	}
	if len(inv.All) != 1 || inv.All[0].Mapped || inv.All[0].Product != "" {
		t.Fatalf("todas = %+v", inv.All)
	}
}

func TestDiscoverSinBackendDegrada(t *testing.T) {
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[0] == "list-units":
			return []byte(`[{"unit":"apache2.service","description":"Apache"}]`), nil
		case name == "systemctl" && args[0] == "show":
			return []byte("ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 ; }\nId=apache2.service\n"), nil
		case name == "ss":
			return []byte(""), nil
		case name == "podman":
			return []byte(`[]`), nil
		}
		t.Fatalf("no debía ejecutar %s %v sin backend", name, args)
		return nil, nil
	}}

	mapping, err := LoadMapping("../../demo/mapping.json")
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	selection := Selection{Family: FamilyUnknown, Source: SourceProbe}
	inv, err := DiscoverWith(context.Background(), runner, mapping, selection)
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	if len(inv.Warnings) == 0 || !containsWarning(inv.Warnings, "sin backend de paquetes") {
		t.Fatalf("warnings = %v", inv.Warnings)
	}
	if len(inv.Services) != 1 || inv.Services[0].Product != "apache2" || inv.Services[0].Version != "" {
		t.Fatalf("servicios = %+v", inv.Services)
	}
}

func containsWarning(warnings []string, needle string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, needle) {
			return true
		}
	}
	return false
}
