package exposure

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/discovery"
)

type fakeRunner struct {
	outputs map[string][]byte
	errs    map[string]error
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	if err, ok := f.errs[key]; ok {
		return nil, err
	}
	if out, ok := f.outputs[key]; ok {
		return out, nil
	}
	return nil, errors.New("no disponible: " + key)
}

type fakeKeys struct {
	keys     []KeyUser
	warnings []string
}

func (f fakeKeys) Keys(context.Context) ([]KeyUser, []string) {
	return f.keys, f.warnings
}

func listening(port int, scope string, addresses ...string) discovery.ListeningPort {
	return discovery.ListeningPort{Port: port, Scope: scope, Addresses: addresses}
}

func sshHome(t *testing.T, root, user, body string) string {
	t.Helper()
	home := filepath.Join(root, user)
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("crear %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(body), 0o600); err != nil {
		t.Fatalf("escribir authorized_keys de %s: %v", user, err)
	}
	return home
}

const lastlogFixture = `Username         Port     From             Latest
bob              pts/0                     Mon Jan  2 08:30:00 +0000 2020
`

type countingRunner struct {
	calls int
}

func (r *countingRunner) Run(context.Context, string, ...string) ([]byte, error) {
	r.calls++
	return nil, errors.New("no debe ejecutarse en la demo")
}

func TestDemoNoLeeArchivosReales(t *testing.T) {
	runner := &countingRunner{}
	inv := &discovery.Inventory{
		All: []discovery.Service{
			{Name: "telnetd", Kind: "systemd", Product: "telnetd", Listening: []discovery.ListeningPort{listening(23, discovery.ScopeTodas, "0.0.0.0")}},
			{Name: "apache2", Kind: "systemd", Product: "apache2", Listening: []discovery.ListeningPort{listening(80, discovery.ScopeTodas, "0.0.0.0")}},
		},
	}
	findings, warnings := Review(context.Background(), inv, Options{
		Keys:   NoKeys{},
		Access: NoAccess{},
		Runner: runner,
	})
	if runner.calls != 0 {
		t.Fatalf("la demo ejecutó %d comandos del host", runner.calls)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	kinds := map[string]int{}
	for _, finding := range findings {
		kinds[finding.Kind]++
	}
	if kinds[KindTelnet] == 0 || kinds[KindAllInterfaces] == 0 || kinds[KindSSHUnused] != 0 {
		t.Fatalf("hallazgos de la demo = %+v", findings)
	}
}

func TestReviewTelnetSeveridadPorAmbito(t *testing.T) {
	services := []discovery.Service{
		{Name: "telnetd", Listening: []discovery.ListeningPort{listening(23, discovery.ScopeTodas, "0.0.0.0", "::")}},
		{Name: "telnet-local", Listening: []discovery.ListeningPort{listening(23, discovery.ScopeLoopback, "127.0.0.1")}},
		{Name: "telnet-red", Listening: []discovery.ListeningPort{listening(23, discovery.ScopeRed, "192.168.1.10")}},
	}

	findings := ReviewTelnet(services, nil)
	if len(findings) != 3 {
		t.Fatalf("hallazgos = %+v", findings)
	}

	want := map[string]string{
		"telnetd":      SeverityAlta,
		"telnet-local": SeverityMedia,
		"telnet-red":   SeverityMedia,
	}
	for _, finding := range findings {
		if finding.Kind != KindTelnet {
			t.Fatalf("kind = %q", finding.Kind)
		}
		if finding.Severity != want[finding.Service] {
			t.Fatalf("%s severidad = %q, quiero %q", finding.Service, finding.Severity, want[finding.Service])
		}
		if finding.ID == "" {
			t.Fatalf("hallazgo sin id: %+v", finding)
		}
		if !strings.Contains(finding.Evidence, ":23") {
			t.Fatalf("evidencia sin puerto: %q", finding.Evidence)
		}
	}
}

func TestReviewAllInterfacesExcluyeLoopbackYTelnet(t *testing.T) {
	services := []discovery.Service{
		{Name: "postgresql", Listening: []discovery.ListeningPort{
			listening(5432, discovery.ScopeTodas, "0.0.0.0", "::"),
			listening(22, discovery.ScopeLoopback, "127.0.0.1"),
		}},
		{Name: "cups", Listening: []discovery.ListeningPort{listening(631, discovery.ScopeLoopback, "127.0.0.1")}},
		{Name: "telnetd", Listening: []discovery.ListeningPort{listening(23, discovery.ScopeTodas, "0.0.0.0")}},
	}

	findings := ReviewAllInterfaces(services, nil)
	if len(findings) != 1 {
		t.Fatalf("hallazgos = %+v", findings)
	}
	finding := findings[0]
	if finding.Service != "postgresql" || finding.Severity != SeverityMedia {
		t.Fatalf("hallazgo = %+v", finding)
	}
	if !strings.Contains(finding.Evidence, ":5432") {
		t.Fatalf("evidencia sin puerto: %q", finding.Evidence)
	}
	if strings.Contains(finding.Evidence, "127.0.0.1") || strings.Contains(finding.Evidence, ":23") {
		t.Fatalf("evidencia incluye loopback o telnet: %q", finding.Evidence)
	}
}

func TestReviewAllInterfacesPuertoSinServicio(t *testing.T) {
	findings := ReviewAllInterfaces(nil, []discovery.ListeningPort{
		listening(8080, discovery.ScopeTodas, "0.0.0.0"),
	})

	if len(findings) != 1 || findings[0].Service != "tcp/8080" {
		t.Fatalf("hallazgos = %+v", findings)
	}
}

func TestReviewSSHUsaLastlog(t *testing.T) {
	root := t.TempDir()
	home := sshHome(t, root, "bob", "ssh-ed25519 AAAAB3Nza bob@demo\n")

	runner := &fakeRunner{outputs: map[string][]byte{
		"lastlog -b 730": []byte(lastlogFixture),
	}}

	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Runner:       runner,
		Keys:         HomeKeys{Homes: []string{home}},
		InactiveDays: 730,
		Now:          func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) },
	})
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	if len(findings) != 1 {
		t.Fatalf("hallazgos = %+v", findings)
	}
	finding := findings[0]
	if finding.Kind != KindSSHUnused || finding.Severity != SeverityMedia {
		t.Fatalf("hallazgo = %+v", finding)
	}
	if finding.Source != "lastlog" {
		t.Fatalf("fuente = %q", finding.Source)
	}
	for _, needle := range []string{"bob", filepath.Join(home, ".ssh", "authorized_keys"), "2020"} {
		if !strings.Contains(finding.Evidence, needle) {
			t.Fatalf("evidencia sin %q: %q", needle, finding.Evidence)
		}
	}
}

func TestReviewSSHFallbackLastlog2(t *testing.T) {
	root := t.TempDir()
	home := sshHome(t, root, "bob", "ssh-ed25519 AAAAB3Nza bob@demo\n")

	runner := &fakeRunner{
		outputs: map[string][]byte{
			"lastlog2 -b 730": []byte(lastlogFixture),
		},
		errs: map[string]error{
			"lastlog -b 730": errors.New("lastlog no instalado"),
		},
	}

	findings, _ := ReviewSSH(context.Background(), nil, Options{
		Runner:       runner,
		Keys:         HomeKeys{Homes: []string{home}},
		InactiveDays: 730,
		Now:          func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) },
	})
	if len(findings) != 1 || findings[0].Source != "lastlog2" {
		t.Fatalf("hallazgos = %+v", findings)
	}
}

func TestReviewSSHFallbackWtmp(t *testing.T) {
	root := t.TempDir()
	sshHome(t, root, "bob", "ssh-ed25519 AAAAB3Nza bob@demo\n")
	sshHome(t, root, "alice", "ssh-ed25519 AAAAB3Nza alice@demo\n")

	runner := &fakeRunner{
		outputs: map[string][]byte{
			"last -F -n 1000": []byte(`bob      pts/0    10.0.0.5         Mon Jan  2 08:30:00 2020 - Mon Jan  2 09:30:00 2020  (01:00)
alice    pts/1    10.0.0.6         Thu Dec  3 10:00:00 2026 - Thu Dec  3 11:00:00 2026  (01:00)
`),
		},
		errs: map[string]error{
			"lastlog -b 730":  errors.New("lastlog no instalado"),
			"lastlog2 -b 730": errors.New("lastlog2 no instalado"),
		},
	}

	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Runner:       runner,
		Keys:         HomeKeys{Homes: []string{filepath.Join(root, "*")}},
		InactiveDays: 730,
		Now:          func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) },
	})
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	if len(findings) != 1 || findings[0].Service != "host" {
		t.Fatalf("hallazgos = %+v", findings)
	}
	if findings[0].Source != "wtmp" || !strings.Contains(findings[0].Evidence, "bob") {
		t.Fatalf("hallazgo = %+v", findings[0])
	}
}

func TestReviewSSHNuncaConectado(t *testing.T) {
	root := t.TempDir()
	home := sshHome(t, root, "bob", "ssh-ed25519 AAAAB3Nza bob@demo\n")

	runner := &fakeRunner{outputs: map[string][]byte{
		"lastlog -b 730": []byte("Username Port From Latest\nbob **Never logged in**\n"),
	}}

	findings, _ := ReviewSSH(context.Background(), nil, Options{
		Runner: runner,
		Keys:   HomeKeys{Homes: []string{home}},
	})
	if len(findings) != 1 {
		t.Fatalf("hallazgos = %+v", findings)
	}
	if !strings.Contains(strings.ToLower(findings[0].Evidence), "sin conexiones") {
		t.Fatalf("evidencia = %q", findings[0].Evidence)
	}
}

func TestReviewSSHSinFuenteNoReporta(t *testing.T) {
	root := t.TempDir()
	home := sshHome(t, root, "bob", "ssh-ed25519 AAAAB3Nza bob@demo\n")

	runner := &fakeRunner{errs: map[string]error{
		"lastlog -b 730":  errors.New("sin lastlog"),
		"lastlog2 -b 730": errors.New("sin lastlog2"),
		"last -F -n 1000": errors.New("sin wtmp"),
	}}

	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Runner: runner,
		Keys:   HomeKeys{Homes: []string{home}},
	})
	if len(findings) != 0 {
		t.Fatalf("no debe reportar inactivos sin fuente: %+v", findings)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "sin fuente") {
		t.Fatalf("warnings = %v", warnings)
	}
}

func TestReviewSSHDeclaraPermisosFaltantes(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{"lastlog -b 730": []byte(lastlogFixture)}}
	warning := "SSH: no se pudo leer /home/ana/.ssh/authorized_keys: permiso denegado"

	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Runner: runner,
		Keys:   fakeKeys{warnings: []string{warning}},
	})
	if len(findings) != 0 {
		t.Fatalf("hallazgos = %+v", findings)
	}
	if len(warnings) != 1 || warnings[0] != warning {
		t.Fatalf("warnings = %v", warnings)
	}
}

func TestHomeKeysCuentaLlavesYOmiteComentarios(t *testing.T) {
	root := t.TempDir()
	sshHome(t, root, "alice", "# comentario\n\nssh-ed25519 AAAAB3Nza alice@demo\n")
	sshHome(t, root, "bob", "# solo comentarios\n")

	keys, warnings := HomeKeys{Homes: []string{filepath.Join(root, "*")}}.Keys(context.Background())
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	if len(keys) != 1 {
		t.Fatalf("usuarios = %+v", keys)
	}
	if keys[0].User != "alice" || keys[0].Keys != 1 {
		t.Fatalf("usuario = %+v", keys[0])
	}
}

func TestReviewOrdenaAltasPrimero(t *testing.T) {
	services := []discovery.Service{
		{Name: "postgresql", Listening: []discovery.ListeningPort{listening(5432, discovery.ScopeTodas, "0.0.0.0")}},
		{Name: "telnetd", Listening: []discovery.ListeningPort{listening(23, discovery.ScopeTodas, "0.0.0.0")}},
	}

	findings := ReviewTelnet(services, nil)
	findings = append(findings, ReviewAllInterfaces(services, nil)...)
	sortFindings(findings)

	if len(findings) != 2 {
		t.Fatalf("hallazgos = %+v", findings)
	}
	if findings[0].Severity != SeverityAlta || findings[1].Severity != SeverityMedia {
		t.Fatalf("orden = %+v", findings)
	}
}

func TestReviewAllInterfacesAgrupaPorProducto(t *testing.T) {
	services := []discovery.Service{
		{Name: "smbd", Product: "samba", Listening: []discovery.ListeningPort{listening(445, discovery.ScopeTodas, "0.0.0.0")}},
		{Name: "nmbd", Product: "samba", Listening: []discovery.ListeningPort{listening(139, discovery.ScopeTodas, "0.0.0.0")}},
	}

	findings := ReviewAllInterfaces(services, nil)
	if len(findings) != 1 {
		t.Fatalf("hallazgos = %+v", findings)
	}
	if findings[0].Service != "samba" {
		t.Fatalf("servicio = %q", findings[0].Service)
	}
	for _, port := range []string{":139", ":445"} {
		if !strings.Contains(findings[0].Evidence, port) {
			t.Fatalf("evidencia sin %s: %q", port, findings[0].Evidence)
		}
	}
}

func TestReviewAllInterfacesDedupeEvidencia(t *testing.T) {
	port := listening(445, discovery.ScopeTodas, "0.0.0.0")
	services := []discovery.Service{
		{Name: "smbd", Product: "samba", Listening: []discovery.ListeningPort{port}},
		{Name: "nmbd", Product: "samba", Listening: []discovery.ListeningPort{port}},
	}

	findings := ReviewAllInterfaces(services, nil)
	if len(findings) != 1 {
		t.Fatalf("hallazgos = %+v", findings)
	}
	if got := strings.Count(findings[0].Evidence, "0.0.0.0:445"); got != 1 {
		t.Fatalf("evidencia duplicada %d veces: %q", got, findings[0].Evidence)
	}
}
