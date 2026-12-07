package detect

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func containerRunner(osRelease string, packages []byte) *fakeRunner {
	return &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		if name != "podman" || len(args) == 0 || args[0] != "exec" {
			return nil, errors.New("comando inesperado: " + name + " " + strings.Join(args, " "))
		}
		for _, arg := range args {
			switch arg {
			case "cat":
				return []byte(osRelease), nil
			case "dpkg-query", "pacman":
				return packages, nil
			}
		}
		return nil, errors.New("subcomando inesperado: " + strings.Join(args, " "))
	}}
}

func TestContainerScan(t *testing.T) {
	t.Run("debian", func(t *testing.T) {
		runner := containerRunner("ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n",
			[]byte("apache2-bin\tapache2\t2.4.71-1~deb13u1\n"))
		inspection := ContainerScanner{Runner: runner}.Inspect(context.Background(), "web", "apache2:2.4", []string{"apache2"})

		if inspection.Family != "debian" || inspection.Ecosystem != "Debian:13" {
			t.Fatalf("inspección = %+v", inspection)
		}
		if got := inspection.Packages["apache2"]; got != "2.4.71-1~deb13u1" {
			t.Fatalf("paquetes = %+v", inspection.Packages)
		}
		if len(inspection.Warnings) != 0 {
			t.Fatalf("warnings = %v", inspection.Warnings)
		}
	})

	t.Run("arch", func(t *testing.T) {
		runner := containerRunner("ID=arch\n", []byte("apache 2.4.62-1\n"))
		inspection := ContainerScanner{Runner: runner}.Inspect(context.Background(), "web", "httpd:2.4", []string{"apache"})

		if inspection.Family != "arch" {
			t.Fatalf("inspección = %+v", inspection)
		}
		if got := inspection.Packages["apache"]; got != "2.4.62-1" {
			t.Fatalf("paquetes = %+v", inspection.Packages)
		}
	})

	t.Run("salida inválida", func(t *testing.T) {
		runner := containerRunner("ID=debian\nVERSION_ID=13\n", []byte("linea sin tabuladores\n"))
		inspection := ContainerScanner{Runner: runner}.Inspect(context.Background(), "web", "apache2:2.4", []string{"apache2"})

		if len(inspection.Packages) != 0 {
			t.Fatalf("paquetes = %+v", inspection.Packages)
		}
		if len(inspection.Warnings) == 0 {
			t.Fatal("esperaba un warning por la salida inválida")
		}
	})

	t.Run("sin os-release", func(t *testing.T) {
		runner := &fakeRunner{run: func(string, []string) ([]byte, error) {
			return nil, errors.New("no such container")
		}}
		inspection := ContainerScanner{Runner: runner}.Inspect(context.Background(), "web", "apache2:2.4", nil)
		if len(inspection.Warnings) == 0 || len(inspection.Packages) != 0 {
			t.Fatalf("inspección = %+v", inspection)
		}
	})
}

func TestContainerUnsupported(t *testing.T) {
	runner := containerRunner("ID=oracle\nID_LIKE=\"fedora\"\n", []byte(""))
	inspection := ContainerScanner{Runner: runner}.Inspect(context.Background(), "compras-mysql8", "mysql:8", []string{"mysql-server"})

	if inspection.Family != "unknown" {
		t.Fatalf("familia = %q", inspection.Family)
	}
	if len(inspection.Packages) != 0 {
		t.Fatalf("paquetes = %+v", inspection.Packages)
	}
	if len(inspection.Warnings) == 0 || !strings.Contains(inspection.Warnings[0], "oracle") {
		t.Fatalf("warning sin familia no soportada: %v", inspection.Warnings)
	}
}
