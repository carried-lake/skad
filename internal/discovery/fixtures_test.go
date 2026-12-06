package discovery

import (
	"context"
	"strings"
	"testing"
)

func TestFixtureRunnerRespondeDescubrimiento(t *testing.T) {
	runner, err := LoadFixtureRunner("../../demo/host-fixtures.json", nil)
	if err != nil {
		t.Fatalf("LoadFixtureRunner: %v", err)
	}
	ctx := context.Background()

	list, err := runner.Run(ctx, "systemctl", "list-units", "--type=service", "--state=running", "--output=json")
	if err != nil {
		t.Fatalf("list-units: %v", err)
	}
	units, err := parseUnitList(list)
	if err != nil || len(units) != 5 {
		t.Fatalf("units = %v (%v), quiero 5", units, err)
	}

	show, err := runner.Run(ctx, "systemctl", "show", "apache2.service", "-p", "Id", "-p", "ExecStart")
	if err != nil || !strings.Contains(string(show), "apache2.service") {
		t.Fatalf("show = %q (%v)", show, err)
	}

	packages, err := runner.Run(ctx, "dpkg-query", "-W")
	if err != nil {
		t.Fatalf("dpkg -W: %v", err)
	}
	if list, err := parsePackageList(packages); err != nil || len(list) != 5 {
		t.Fatalf("paquetes = %v (%v), quiero 5", list, err)
	}

	owners, err := runner.Run(ctx, "dpkg-query", "-S", "/usr/sbin/apache2")
	if err != nil {
		t.Fatalf("dpkg -S: %v", err)
	}
	if got := parseSearchOwners(owners)["/usr/sbin/apache2"]; got != "apache2-bin" {
		t.Fatalf("dueño = %q, quiero apache2-bin", got)
	}

	sockets, err := runner.Run(ctx, "ss", "-ltnH")
	if err != nil || len(sockets) == 0 {
		t.Fatalf("ss = %q (%v)", sockets, err)
	}

	containers, err := runner.Run(ctx, "podman", "ps", "--format", "json")
	if err != nil || strings.TrimSpace(string(containers)) != "[]" {
		t.Fatalf("podman = %q (%v)", containers, err)
	}
}

func TestFixtureRunnerDelegaComandosExternos(t *testing.T) {
	called := ""
	fallback := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		called = name + " " + strings.Join(args, " ")
		return []byte("real"), nil
	}}

	runner, err := LoadFixtureRunner("../../demo/host-fixtures.json", fallback)
	if err != nil {
		t.Fatalf("LoadFixtureRunner: %v", err)
	}

	out, err := runner.Run(context.Background(), "lastlog", "-b")
	if err != nil {
		t.Fatalf("fallback: %v", err)
	}
	if string(out) != "real" || called != "lastlog -b" {
		t.Fatalf("salida = %q, llamada = %q", out, called)
	}
}
