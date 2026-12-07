package remediation

import (
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/priority"
)

func TestForSinTipoDevuelveFalso(t *testing.T) {
	if _, ok := For(priority.Candidate{Kind: "desconocido"}, Env{}); ok {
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

func TestCVEDebian(t *testing.T) {
	plan, ok := For(cveCandidate("apache2", "2.4.67-1", "apache2"),
		Env{Family: "debian", Backend: "dpkg"})
	if !ok {
		t.Fatal("una CVE con versión corregida debe tener plan")
	}
	text := planText(plan)
	for _, needle := range []string{
		"apache2", "2.4.67-1", "sudo apt install --only-upgrade apache2",
		"dpkg-query -W -f='${Version}' apache2",
	} {
		if !strings.Contains(text, needle) {
			t.Fatalf("plan Debian sin %q:\n%s", needle, text)
		}
	}
	if !strings.Contains(text, "Verific") {
		t.Fatalf("el plan Debian no incluye verificación:\n%s", text)
	}
}

func TestCVEArch(t *testing.T) {
	plan, ok := For(cveCandidate("apache", "2.4.67-1", "apache"),
		Env{Family: "arch", Backend: "pacman"})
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
		Env{Family: "windows", Backend: "registry"})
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
	plan, _ := For(cveCandidate("exchange", "15.2.1544.4", "msrc"), Env{Family: "windows"})
	text := planText(plan)
	if !strings.Contains(text, "15.2.1544.4") {
		t.Fatalf("el plan Windows debe mostrar el build disponible:\n%s", text)
	}
}

func TestFamiliaDesconocida(t *testing.T) {
	for _, env := range []Env{{Family: "unknown"}, {}, {Family: "debian", Backend: "rpm"}} {
		plan, ok := For(cveCandidate("apache2", "2.4.67-1", "apache2"), env)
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
		Env{Family: "debian", Backend: "dpkg"})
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
	plan, ok := For(candidate, Env{})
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
	plan, ok := For(candidate, Env{})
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
	plan, ok := For(candidate, Env{})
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
			first, okFirst := For(candidate, env)
			second, okSecond := For(candidate, env)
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
