package discovery

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParsePacmanQ(t *testing.T) {
	packages, err := parsePacmanQ([]byte("apache 2.4.62-1\nopenssh 10.6p2-1.1\n"))
	if err != nil {
		t.Fatalf("parsePacmanQ: %v", err)
	}
	if len(packages) != 2 {
		t.Fatalf("paquetes = %+v, quiero 2", packages)
	}
	apache := packages[0]
	if apache.Name != "apache" || apache.Version != "2.4.62-1" {
		t.Fatalf("apache = %+v", apache)
	}
	if got := apache.SourceName(); got != "apache" {
		t.Fatalf("SourceName = %q, quiero apache", got)
	}
	if openssh := packages[1]; openssh.Name != "openssh" || openssh.Version != "10.6p2-1.1" {
		t.Fatalf("openssh = %+v", openssh)
	}
}

func TestParsePacmanQFormatoInvalido(t *testing.T) {
	_, err := parsePacmanQ([]byte("apache\n"))
	if err == nil {
		t.Fatal("una línea sin versión debe ser error")
	}
	if !strings.Contains(err.Error(), "apache") {
		t.Fatalf("error = %q, debe nombrar la línea", err)
	}
}

func TestParsePacmanQo(t *testing.T) {
	owners := parsePacmanQo([]byte(
		"/usr/bin/httpd is owned by apache 2.4.62-1\n" +
			"/usr/bin/sshd is owned by openssh 10.6p2-1.1\n"))
	if len(owners) != 2 {
		t.Fatalf("dueños = %+v, quiero 2", owners)
	}
	if got := owners["/usr/bin/httpd"]; got != "apache" {
		t.Fatalf("httpd = %q, quiero apache", got)
	}
	if got := owners["/usr/bin/sshd"]; got != "openssh" {
		t.Fatalf("sshd = %q, quiero openssh", got)
	}
}

func TestParsePacmanQoRutaDesconocida(t *testing.T) {
	owners := parsePacmanQo([]byte(
		"error: No package owns /no/existe\n" +
			"/usr/bin/httpd is owned by apache 2.4.62-1\n"))
	if _, ok := owners["/no/existe"]; ok {
		t.Fatalf("se registró una ruta sin dueño: %+v", owners)
	}
	if got := owners["/usr/bin/httpd"]; got != "apache" {
		t.Fatalf("httpd = %q, quiero apache", got)
	}
}

func TestParsePacmanQoConExitUno(t *testing.T) {
	calls := 0
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		calls++
		return []byte("/usr/bin/httpd is owned by apache 2.4.62-1\n"), errors.New("exit status 1")
	}}

	owners, err := PacmanBackend{}.Owners(context.Background(), runner,
		[]string{"/usr/bin/httpd", "/no/existe"})
	if err != nil {
		t.Fatalf("Owners no debe fallar con salida válida: %v", err)
	}
	if owners["/usr/bin/httpd"] != "apache" {
		t.Fatalf("dueños = %+v", owners)
	}
	if calls != 1 {
		t.Fatalf("llamadas = %d, quiero una sola invocación", calls)
	}
}
