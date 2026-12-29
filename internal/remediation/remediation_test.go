package remediation

import (
	"strings"
	"testing"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/priority"
)

func TestForSinTipoDevuelveFalso(t *testing.T) {
	if _, ok := For(priority.Candidate{Kind: "desconocido"}, Env{}, Target{}); ok {
		t.Fatal("un tipo desconocido no debe tener plan")
	}
}

func planText(plan Plan) string {
	var builder strings.Builder
	builder.WriteString(plan.Summary)
	builder.WriteString("\n")
	for _, step := range plan.Steps {
		builder.WriteString(step.Text)
		builder.WriteString("\n")
		builder.WriteString(step.Command)
		builder.WriteString("\n")
	}
	return builder.String()
}

func cveCandidate(service, fixed, source string) priority.Candidate {
	return priority.Candidate{
		Key: "cve:CVE-2026-0002:" + service, Kind: priority.KindCVE,
		Service: service, CVEID: "CVE-2026-0002",
		Severity: "ALTA", FixedVersion: fixed, Source: source,
	}
}

func TestRemediacionNoProponeVersionAnterior(t *testing.T) {
	env := Env{Family: "debian", Backend: "dpkg"}

	covered := cveCandidate("apache2", "2.4.69", "apache2")
	covered.InstalledVersion = "2.4.71"
	covered.Status = "afecta"
	plan, ok := For(covered, env, Target{})
	if !ok {
		t.Fatal("la CVE cubierta debe tener plan")
	}
	text := planText(plan)
	if strings.Contains(text, "sudo apt") || strings.Contains(text, "2.4.69") {
		t.Fatalf("no debe proponer actualizar a una versión anterior:\n%s", text)
	}
	if !strings.Contains(strings.ToLower(text), "versión instalada") ||
		!strings.Contains(strings.ToLower(text), "no hay actualización") {
		t.Fatalf("el plan debe explicar que la versión instalada ya cubre el hallazgo:\n%s", text)
	}

	notAffected := cveCandidate("apache2", "2.4.69", "apache2")
	notAffected.InstalledVersion = "2.4.68"
	notAffected.Status = "no_afecta"
	plan, ok = For(notAffected, env, Target{})
	if !ok {
		t.Fatal("la CVE no_afecta debe tener plan informativo")
	}
	text = planText(plan)
	if strings.Contains(text, "sudo apt") || strings.Contains(strings.ToLower(text), "actualizar apache2") {
		t.Fatalf("una CVE no_afecta no debe proponer actualización:\n%s", text)
	}

	pending := cveCandidate("apache2", "2.4.69", "apache2")
	pending.InstalledVersion = "2.4.68"
	pending.Status = "afecta"
	plan, ok = For(pending, env, Target{})
	if !ok {
		t.Fatal("la CVE pendiente debe tener plan")
	}
	text = planText(plan)
	for _, needle := range []string{"Actualizar apache2 a 2.4.69", "sudo apt install --only-upgrade apache2"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("el plan afectado debe conservar %q:\n%s", needle, text)
		}
	}
}

func TestContextoEntorno(t *testing.T) {
	candidate := cveCandidate("apache2", "2.4.67-1", "apache2")
	host, ok := For(candidate, Env{Family: "debian", Backend: "dpkg"}, Target{})
	if !ok {
		t.Fatal("la CVE debe tener plan en host")
	}
	if host.Context != "debian/dpkg · host" {
		t.Fatalf("contexto host = %q, quiero debian/dpkg · host", host.Context)
	}

	container, ok := For(candidate, Env{Family: "debian", Backend: "dpkg", Runtime: "podman"}, Target{})
	if !ok {
		t.Fatal("la CVE debe tener plan en contenedor")
	}
	if !strings.Contains(container.Context, "contenedor podman") {
		t.Fatalf("contexto contenedor = %q", container.Context)
	}

	unknown, ok := For(candidate, Env{}, Target{})
	if !ok {
		t.Fatal("la CVE debe tener plan con entorno desconocido")
	}
	if unknown.Context != "desconocido" {
		t.Fatalf("contexto desconocido = %q", unknown.Context)
	}

	named, ok := For(candidate, Env{Family: "debian", Backend: "dpkg"},
		Target{Container: true, Name: "web"})
	if !ok {
		t.Fatal("la CVE de un contenedor debe tener plan")
	}
	if named.Context != `debian/dpkg · contenedor podman "web"` {
		t.Fatalf("contexto contenedor con nombre = %q", named.Context)
	}

	unnamed, ok := For(candidate, Env{Family: "debian", Backend: "dpkg"}, Target{Container: true})
	if !ok {
		t.Fatal("la CVE de varios contenedores debe tener plan")
	}
	if unnamed.Context != "debian/dpkg · contenedor podman" {
		t.Fatalf("contexto contenedor sin nombre = %q", unnamed.Context)
	}
}

func TestCVEDentroDeContenedor(t *testing.T) {
	env := Env{Family: "debian", Backend: "dpkg", Runtime: "podman"}
	plan, ok := For(cveCandidate("apache2", "2.4.67-1", "apache2"), env, Target{})
	if !ok {
		t.Fatal("la CVE dentro de un contenedor debe tener plan")
	}
	text := strings.ToLower(planText(plan))
	for _, needle := range []string{"imagen", "despliegue", "efímero"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan CVE dentro de contenedor sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"apt", "pacman", "ufw", "systemd"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("plan CVE dentro de contenedor no debe usar %q:\n%s", forbidden, text)
		}
	}
}

func TestSSHDentroDeContenedorConservaLlave(t *testing.T) {
	env := Env{Family: "debian", Backend: "dpkg", Runtime: "podman"}
	candidate := priority.Candidate{
		Key: "exposure:ssh-unused:bob", Kind: "ssh-unused", Service: "ssh",
	}
	plan, ok := For(candidate, env, Target{})
	if !ok {
		t.Fatal("el SSH sin uso dentro de un contenedor debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"authorized_keys", "bob", "imagen"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan SSH dentro de contenedor sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"ufw", "systemd"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("plan SSH dentro de contenedor no debe usar %q:\n%s", forbidden, text)
		}
	}
}

func TestExposicionWindows(t *testing.T) {
	env := Env{Family: "windows", Backend: "registry"}
	telnet := priority.Candidate{
		Key: "exposure:telnet:tcp/23", Kind: "telnet", Service: "host",
		Port: "23/todas", Severity: "alta", Evidence: "ss: 0.0.0.0:23 (todas)",
	}
	plan, ok := For(telnet, env, Target{})
	if !ok {
		t.Fatal("Telnet en Windows debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"Get-NetTCPConnection", "New-NetFirewallRule", "23"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan Telnet Windows sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"ss -ltnp", "ufw"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("plan Telnet Windows no debe usar %q:\n%s", forbidden, text)
		}
	}

	all := priority.Candidate{
		Key: "exposure:all-interfaces:smbd", Kind: "all-interfaces",
		Service: "samba", Severity: "media", Evidence: "0.0.0.0:445 (todas)",
	}
	plan, ok = For(all, env, Target{})
	if !ok {
		t.Fatal("todas las interfaces en Windows debe tener plan")
	}
	text = planText(plan)
	for _, needle := range []string{"Get-NetTCPConnection", "New-NetFirewallRule", "445", "loopback"} {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(needle)) {
			t.Fatalf("plan all-interfaces Windows sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"ss -ltnp", "ufw"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("plan all-interfaces Windows no debe usar %q:\n%s", forbidden, text)
		}
	}
}

func TestSSHWindows(t *testing.T) {
	candidate := priority.Candidate{
		Key: "exposure:ssh-unused:bob", Kind: "ssh-unused", Service: "ssh",
		Severity: "media",
		Evidence: "authorized_keys /home/bob/.ssh/authorized_keys · sin conexiones registradas",
	}
	plan, ok := For(candidate, Env{Family: "windows", Backend: "registry"}, Target{})
	if !ok {
		t.Fatal("SSH sin uso en Windows debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"authorized_keys", "Get-LocalUser", "Disable-LocalUser", "bob"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan SSH Windows sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"ss -ltnp", "ufw"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("plan SSH Windows no debe usar %q:\n%s", forbidden, text)
		}
	}
}

func TestCVEContenedor(t *testing.T) {
	plan, ok := For(cveCandidate("apache2", "2.4.67-1", "apache2"),
		Env{Family: "debian", Backend: "dpkg"},
		Target{Container: true, Name: "web", Image: "docker.io/library/httpd:2.4.66"})
	if !ok {
		t.Fatal("la CVE de un contenedor debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"web", "docker.io/library/httpd:2.4.66", "podman", "imagen"} {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(needle)) {
			t.Fatalf("plan CVE contenedor sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"apt", "pacman"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("plan CVE contenedor no debe usar %q:\n%s", forbidden, text)
		}
	}
}

func TestCVEContenedorGenerico(t *testing.T) {
	plan, ok := For(cveCandidate("apache2", "2.4.67-1", "apache2"),
		Env{Family: "debian", Backend: "dpkg"}, Target{Container: true})
	if !ok {
		t.Fatal("la CVE de varios contenedores debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"contenedor", "podman"} {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(needle)) {
			t.Fatalf("plan CVE contenedor genérico sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"apt", "pacman"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("plan CVE contenedor genérico no debe usar %q:\n%s", forbidden, text)
		}
	}
}

func TestExposicionContenedor(t *testing.T) {
	telnet := priority.Candidate{
		Key: "exposure:telnet:tcp/23", Kind: "telnet", Service: "host",
		Port: "23/todas", Severity: "alta", Evidence: "ss: 0.0.0.0:23 (todas)",
	}
	plan, ok := For(telnet, Env{Family: "debian", Backend: "dpkg"},
		Target{Container: true, Name: "web", Image: "docker.io/library/httpd:2.4.66"})
	if !ok {
		t.Fatal("Telnet de un contenedor debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"podman", "web", "127.0.0.1:23:23", "host"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan Telnet contenedor sin %q:\n%s", needle, text)
		}
	}
	if strings.Contains(text, "ufw") {
		t.Fatalf("plan Telnet contenedor no debe usar ufw:\n%s", text)
	}

	all := priority.Candidate{
		Key: "exposure:all-interfaces:web", Kind: "all-interfaces",
		Service: "httpd", Severity: "media", Evidence: "0.0.0.0:8080 (todas)",
	}
	plan, ok = For(all, Env{Family: "debian", Backend: "dpkg"},
		Target{Container: true, Name: "web", Image: "docker.io/library/httpd:2.4.66"})
	if !ok {
		t.Fatal("todas las interfaces de un contenedor debe tener plan")
	}
	text = planText(plan)
	for _, needle := range []string{"podman", "web", "127.0.0.1:8080:8080"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan all-interfaces contenedor sin %q:\n%s", needle, text)
		}
	}
	if strings.Contains(text, "ufw") {
		t.Fatalf("plan all-interfaces contenedor no debe usar ufw:\n%s", text)
	}
}

func TestSkadDentroDeContenedor(t *testing.T) {
	env := Env{Family: "debian", Backend: "dpkg", Runtime: "podman"}
	candidates := []priority.Candidate{
		{Key: "exposure:telnet:tcp/23", Kind: "telnet", Service: "host", Port: "23/todas"},
		{Key: "exposure:all-interfaces:web", Kind: "all-interfaces", Service: "httpd", Port: "8080/todas"},
	}
	for _, candidate := range candidates {
		plan, ok := For(candidate, env, Target{})
		if !ok {
			t.Fatalf("%s debe tener plan", candidate.Kind)
		}
		text := planText(plan)
		for _, forbidden := range []string{"ufw", "systemd"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("plan %s dentro de contenedor no debe usar %q:\n%s", candidate.Kind, forbidden, text)
			}
		}
		for _, needle := range []string{"imagen", "despliegue", "host"} {
			if !strings.Contains(strings.ToLower(text), needle) {
				t.Fatalf("plan %s dentro de contenedor sin %q:\n%s", candidate.Kind, needle, text)
			}
		}
	}
}

func TestCVEDebian(t *testing.T) {
	plan, ok := For(cveCandidate("apache2", "2.4.67-1", "apache2"),
		Env{Family: "debian", Backend: "dpkg"}, Target{})
	if !ok {
		t.Fatal("una CVE con versión corregida debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{
		"apache2", "2.4.67-1", "sudo apt update",
		"sudo apt install --only-upgrade apache2",
		"dpkg-query -W -f='${Version}' apache2",
		"sudo systemctl restart apache2",
	} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan Debian sin %q:\n%s", needle, text)
		}
	}
	updateAt := strings.Index(text, "sudo apt update")
	installAt := strings.Index(text, "sudo apt install --only-upgrade apache2")
	if updateAt < 0 || installAt < 0 || updateAt > installAt {
		t.Fatalf("apt update debe ir antes de actualizar el paquete:\n%s", text)
	}
	if !strings.Contains(text, "Verific") {
		t.Fatalf("el plan Debian no incluye verificación:\n%s", text)
	}
}

func TestReinicioUsaUnidadesDetectadas(t *testing.T) {
	candidate := cveCandidate("samba", "2:4.22.12+dfsg-0+deb13u1", "samba")
	candidate.Units = []string{"smbd", "nmbd"}
	plan, ok := For(candidate, Env{Family: "debian", Backend: "dpkg"}, Target{})
	if !ok {
		t.Fatal("la CVE de samba debe tener plan")
	}
	text := planText(plan)
	if strings.Contains(text, "restart samba") {
		t.Fatalf("no debe reiniciar el nombre del producto:\n%s", text)
	}
	for _, unit := range []string{"smbd", "nmbd"} {
		if !strings.Contains(text, "sudo systemctl restart ") || !strings.Contains(text, unit) {
			t.Fatalf("el reinicio debe incluir la unidad %s:\n%s", unit, text)
		}
	}
}

func TestCVEArch(t *testing.T) {
	plan, ok := For(cveCandidate("apache", "2.4.67-1", "apache"),
		Env{Family: "arch", Backend: "pacman"}, Target{})
	if !ok {
		t.Fatal("una CVE de Arch debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{
		"sudo pacman -Syu", "completa", "pacman -Q apache",
	} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan Arch sin %q:\n%s", needle, text)
		}
	}
	if strings.Contains(text, "pacman -S apache") {
		t.Fatalf("el plan Arch no debe sugerir actualización parcial:\n%s", text)
	}
}

func TestCVEWindows(t *testing.T) {
	plan, ok := For(cveCandidate("sqlserver", "KB5044284 (build 10.0.20348.2582)", "msrc"),
		Env{Family: "windows", Backend: "registry"}, Target{})
	if !ok {
		t.Fatal("una CVE de Windows debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"KB5044284", "Windows Update", "reinici"} {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(needle)) {
			t.Fatalf("plan Windows sin %q:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"apt", "pacman"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("el plan Windows no debe usar %q:\n%s", forbidden, text)
		}
	}
}

func TestCVEWindowsSinKB(t *testing.T) {
	plan, _ := For(cveCandidate("exchange", "15.2.1544.4", "msrc"), Env{Family: "windows"}, Target{})
	text := planText(plan)
	if !strings.Contains(text, "15.2.1544.4") {
		t.Fatalf("el plan Windows debe mostrar el build disponible:\n%s", text)
	}
}

func TestFamiliaDesconocida(t *testing.T) {
	for _, env := range []Env{{Family: "unknown"}, {}, {Family: "debian", Backend: "rpm"}} {
		plan, ok := For(cveCandidate("apache2", "2.4.67-1", "apache2"), env, Target{})
		if !ok {
			t.Fatalf("la CVE debe tener plan genérico con %+v", env)
		}
		text := planText(plan)
		if !strings.Contains(text, "2.4.67-1") {
			t.Fatalf("el plan genérico no menciona la versión corregida:\n%s", text)
		}
		if strings.Contains(text, "apt") || strings.Contains(text, "pacman") {
			t.Fatalf("el plan genérico no debe inventar un gestor:\n%s", text)
		}
		if len(plan.Steps) < 2 {
			t.Fatalf("el plan genérico necesita pasos de actualización y verificación: %+v", plan.Steps)
		}
	}
}

func TestCVESinVersionCorregida(t *testing.T) {
	plan, ok := For(cveCandidate("apache2", "", "apache2"),
		Env{Family: "debian", Backend: "dpkg"}, Target{})
	if !ok {
		t.Fatal("una CVE sin versión corregida debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"no publica", "aviso", "exposición"} {
		if !strings.Contains(strings.ToLower(text), needle) {
			t.Fatalf("plan sin versión corregida sin %q:\n%s", needle, text)
		}
	}
	for _, step := range plan.Steps {
		if strings.Contains(step.Command, "apt") || strings.Contains(step.Command, "pacman") {
			t.Fatalf("no debe haber comando de actualización: %+v", step)
		}
	}
}

func TestTelnet(t *testing.T) {
	candidate := priority.Candidate{
		Key: "exposure:telnet:tcp/23", Kind: "telnet", Service: "host",
		Port: "23/todas", Severity: "alta", Evidence: "ss: 0.0.0.0:23 (todas)",
	}
	plan, ok := For(candidate, Env{}, Target{})
	if !ok {
		t.Fatal("Telnet debe tener plan")
	}
	text := planText(plan)
	if !strings.Contains(strings.ToLower(plan.Summary), "telnet") {
		t.Fatalf("el resumen debe nombrar Telnet:\n%s", plan.Summary)
	}
	for _, needle := range []string{"ss -ltnp 'sport = :23'", "ufw deny 23/tcp"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan Telnet sin %q:\n%s", needle, text)
		}
	}
	if len(plan.Steps) < 3 {
		t.Fatalf("el plan Telnet necesita identificar, corregir y verificar: %+v", plan.Steps)
	}
	if plan.Steps[len(plan.Steps)-1].Command != "ss -ltnp 'sport = :23'" {
		t.Fatalf("el último paso debe verificar con ss: %+v", plan.Steps[len(plan.Steps)-1])
	}
}

func TestSSHSinUso(t *testing.T) {
	candidate := priority.Candidate{
		Key: "exposure:ssh-unused:bob", Kind: "ssh-unused", Service: "ssh",
		Severity: "media",
		Evidence: "authorized_keys /home/bob/.ssh/authorized_keys · sin conexiones registradas",
	}
	plan, ok := For(candidate, Env{}, Target{})
	if !ok {
		t.Fatal("SSH sin uso debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"bob", "authorized_keys", "manual", "deshabilit"} {
		if !strings.Contains(strings.ToLower(text), needle) {
			t.Fatalf("plan SSH sin uso sin %q:\n%s", needle, text)
		}
	}
	if strings.Contains(text, "sed -i") {
		t.Fatalf("el plan no debe generar un sed destructivo:\n%s", text)
	}
}

func TestTodasLasInterfaces(t *testing.T) {
	candidate := priority.Candidate{
		Key: "exposure:all-interfaces:smbd", Kind: "all-interfaces",
		Service: "samba", Severity: "media", Evidence: "0.0.0.0:445 (todas)",
	}
	plan, ok := For(candidate, Env{}, Target{})
	if !ok {
		t.Fatal("all-interfaces debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{"loopback", "red interna", "ufw", "ss -ltnp 'sport = :445'"} {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(needle)) {
			t.Fatalf("plan all-interfaces sin %q:\n%s", needle, text)
		}
	}
	if !strings.Contains(plan.Summary, "samba") {
		t.Fatalf("el resumen debe nombrar el servicio: %q", plan.Summary)
	}
}

func TestPlanDeterministaEntorno(t *testing.T) {
	candidates := []priority.Candidate{
		cveCandidate("apache2", "2.4.67-1", "apache2"),
		{Key: "exposure:telnet:tcp/23", Kind: "telnet", Port: "23/todas"},
		{Key: "exposure:ssh-unused:bob", Kind: "ssh-unused"},
		{Key: "exposure:all-interfaces:smbd", Kind: "all-interfaces", Service: "samba", Port: "445/todas"},
	}
	envs := []Env{
		{Family: "debian", Backend: "dpkg"},
		{Family: "arch", Backend: "pacman"},
		{Family: "windows", Backend: "registry"},
		{Family: "debian", Backend: "dpkg", Runtime: "podman"},
		{},
	}
	targets := []Target{
		{},
		{Container: true, Name: "web", Image: "docker.io/library/httpd:2.4.66"},
		{Container: true},
	}
	for _, candidate := range candidates {
		for _, env := range envs {
			for _, target := range targets {
				first, okFirst := For(candidate, env, target)
				second, okSecond := For(candidate, env, target)
				if okFirst != okSecond {
					t.Fatalf("el resultado cambió entre llamadas: %v vs %v", okFirst, okSecond)
				}
				if first.Summary != second.Summary || first.Context != second.Context {
					t.Fatalf("plan no determinista para %s: %+v vs %+v", candidate.Key, first, second)
				}
				if planText(first) != planText(second) {
					t.Fatalf("pasos no deterministas para %s", candidate.Key)
				}
			}
		}
	}
}

func TestPlanDeterminista(t *testing.T) {
	candidates := []priority.Candidate{
		cveCandidate("apache2", "2.4.67-1", "apache2"),
		{Key: "exposure:telnet:tcp/23", Kind: "telnet", Port: "23/todas"},
		{Key: "exposure:ssh-unused:bob", Kind: "ssh-unused"},
		{Key: "exposure:all-interfaces:smbd", Kind: "all-interfaces", Service: "samba", Port: "445/todas"},
	}
	envs := []Env{
		{Family: "debian", Backend: "dpkg"},
		{Family: "arch", Backend: "pacman"},
		{Family: "windows", Backend: "registry"},
		{},
	}
	for _, candidate := range candidates {
		for _, env := range envs {
			first, okFirst := For(candidate, env, Target{})
			second, okSecond := For(candidate, env, Target{})
			if okFirst != okSecond {
				t.Fatalf("el resultado cambió entre llamadas: %v vs %v", okFirst, okSecond)
			}
			if len(first.Steps) != len(second.Steps) || first.Summary != second.Summary {
				t.Fatalf("plan no determinista para %s: %+v vs %+v", candidate.Key, first, second)
			}
			for i := range first.Steps {
				if first.Steps[i] != second.Steps[i] {
					t.Fatalf("paso %d no determinista: %+v vs %+v", i, first.Steps[i], second.Steps[i])
				}
			}
		}
	}
}

func TestTargetForServicioVacio(t *testing.T) {
	candidate := priority.Candidate{Service: "   ", Kind: priority.KindCVE}
	services := []discovery.Service{{
		Name: "compras-mysql8", Kind: discovery.KindContainer, Product: "mysql",
		Image: "docker.io/library/mysql:8.0.31",
	}}
	if target := TargetFor(candidate, services); target != (Target{}) {
		t.Fatalf("servicio vacío no debe resolver objetivo: %+v", target)
	}
}

func TestTargetForUnContenedor(t *testing.T) {
	candidate := priority.Candidate{Service: "mysql", Kind: priority.KindCVE}
	services := []discovery.Service{{
		Name: "compras-mysql8", Kind: discovery.KindContainer, Product: "mysql",
		Image: "docker.io/library/mysql:8.0.31",
	}}
	target := TargetFor(candidate, services)
	if !target.Container || target.Name != "compras-mysql8" || target.Image != "docker.io/library/mysql:8.0.31" {
		t.Fatalf("objetivo de un contenedor = %+v", target)
	}
}

func TestTargetForVariosContenedores(t *testing.T) {
	candidate := priority.Candidate{Service: "mysql", Kind: priority.KindCVE}
	services := []discovery.Service{
		{Name: "compras-mysql8", Kind: discovery.KindContainer, Product: "mysql", Image: "mysql:8.0.31"},
		{Name: "reportes-mysql8", Kind: discovery.KindContainer, Product: "mysql", Image: "mysql:8.0.30"},
	}
	target := TargetFor(candidate, services)
	if !target.Container || target.Name != "" || target.Image != "" {
		t.Fatalf("varios contenedores debe ser genérico: %+v", target)
	}
}

func TestTargetForHostNoEsContenedor(t *testing.T) {
	candidate := priority.Candidate{Service: "mysql", Kind: priority.KindCVE}
	services := []discovery.Service{
		{Name: "compras-mysql8", Kind: discovery.KindContainer, Product: "mysql", Image: "mysql:8.0.31"},
		{Name: "mysqld", Kind: discovery.KindSystemd, Product: "mysql"},
	}
	if target := TargetFor(candidate, services); target != (Target{}) {
		t.Fatalf("si el producto también está en host debe preferir host: %+v", target)
	}
	onlyHost := []discovery.Service{{Name: "mysqld", Kind: discovery.KindSystemd, Product: "mysql"}}
	if target := TargetFor(candidate, onlyHost); target != (Target{}) {
		t.Fatalf("un servicio de host no es contenedor: %+v", target)
	}
}

func TestTargetForExposicionPorNombre(t *testing.T) {
	candidate := priority.Candidate{Service: "web", Kind: "telnet"}
	services := []discovery.Service{{
		Name: "web", Kind: discovery.KindContainer, Product: "httpd",
		Image: "docker.io/library/httpd:2.4.66",
	}}
	target := TargetFor(candidate, services)
	if !target.Container || target.Name != "web" || target.Image != "docker.io/library/httpd:2.4.66" {
		t.Fatalf("objetivo por nombre = %+v", target)
	}
	cve := priority.Candidate{Service: "web", Kind: priority.KindCVE}
	if target := TargetFor(cve, services); target != (Target{}) {
		t.Fatalf("una CVE no debe emparejar por nombre de servicio: %+v", target)
	}
}
