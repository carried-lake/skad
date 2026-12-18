package priority

import (
	"strings"
	"testing"
)

func float(value float64) *float64 {
	return &value
}

func TestParseLevel(t *testing.T) {
	for _, value := range []string{"critica", "CRÍTICA", "critical", " critica "} {
		if level, err := ParseLevel(value); err != nil || level != LevelCritica {
			t.Fatalf("ParseLevel(%q) = %v, %v", value, level, err)
		}
	}
	for _, value := range []string{"alta", "HIGH"} {
		if level, err := ParseLevel(value); err != nil || level != LevelAlta {
			t.Fatalf("ParseLevel(%q) = %v, %v", value, level, err)
		}
	}
	for _, value := range []string{"media", "medium", "moderate"} {
		if level, err := ParseLevel(value); err != nil || level != LevelMedia {
			t.Fatalf("ParseLevel(%q) = %v, %v", value, level, err)
		}
	}
	for _, value := range []string{"baja", "low"} {
		if level, err := ParseLevel(value); err != nil || level != LevelBaja {
			t.Fatalf("ParseLevel(%q) = %v, %v", value, level, err)
		}
	}
	for _, value := range []string{"todas", "all", "todos"} {
		if level, err := ParseLevel(value); err != nil || level != LevelTodas {
			t.Fatalf("ParseLevel(%q) = %v, %v", value, level, err)
		}
	}

	if _, err := ParseLevel("urgente"); err == nil {
		t.Fatal("esperaba error para un nivel inválido")
	} else if !strings.Contains(err.Error(), "alta") || !strings.Contains(err.Error(), "todas") {
		t.Fatalf("el error no enumera los valores válidos: %v", err)
	}
}

func TestDefaultLevelYRotacion(t *testing.T) {
	if LevelDefault.Normalize() != LevelAlta {
		t.Fatalf("nivel por defecto = %v, quiero ALTA", LevelDefault.Normalize())
	}

	level := LevelCritica
	want := []Level{LevelAlta, LevelMedia, LevelBaja, LevelTodas, LevelCritica}
	for _, expected := range want {
		level = level.Next()
		if level != expected {
			t.Fatalf("rotación = %v, quiero %v", level, expected)
		}
	}
}

func TestAllowsSeveridad(t *testing.T) {
	cases := []struct {
		level    Level
		severity string
		want     bool
	}{
		{LevelAlta, "ALTA", true},
		{LevelAlta, "CRÍTICA", true},
		{LevelAlta, "MEDIA", false},
		{LevelAlta, "BAJA", false},
		{LevelAlta, "", false},
		{LevelMedia, "MEDIA", true},
		{LevelMedia, "BAJA", false},
		{LevelBaja, "BAJA", true},
		{LevelBaja, "sin dato", false},
		{LevelTodas, "", true},
		{LevelCritica, "ALTA", false},
		{LevelCritica, "CRITICA", true},
	}
	for _, tc := range cases {
		if got := tc.level.Allows(ParseSeverity(tc.severity)); got != tc.want {
			t.Fatalf("%v.Allows(%q) = %v, quiero %v", tc.level, tc.severity, got, tc.want)
		}
	}
}

func TestDecideCVE(t *testing.T) {
	cases := []struct {
		name      string
		candidate Candidate
		want      Action
	}{
		{
			name:      "expuesto alta con KEV",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", Exposed: true, KEV: true},
			want:      ActionActuar,
		},
		{
			name:      "expuesto alta con EPSS sobre umbral",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", Exposed: true, EPSS: float(0.8)},
			want:      ActionActuar,
		},
		{
			name:      "expuesto crítica con noticia",
			candidate: Candidate{Kind: KindCVE, Severity: "CRÍTICA", Exposed: true, News: true},
			want:      ActionActuar,
		},
		{
			name:      "expuesto alta sin explotación",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", Exposed: true},
			want:      ActionRevisar,
		},
		{
			name:      "expuesto media con KEV",
			candidate: Candidate{Kind: KindCVE, Severity: "MEDIA", Exposed: true, KEV: true},
			want:      ActionRevisar,
		},
		{
			name:      "no expuesto alta con KEV",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", KEV: true},
			want:      ActionRevisar,
		},
		{
			name:      "expuesto alta con EPSS bajo",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", Exposed: true, EPSS: float(0.1)},
			want:      ActionRevisar,
		},
	}
	for _, tc := range cases {
		if got := Decide(tc.candidate, DefaultEPSSThreshold); got != tc.want {
			t.Fatalf("%s: Decide = %q, quiero %q", tc.name, got, tc.want)
		}
	}
}

func TestDecideCVELimitadaAMuslNoActua(t *testing.T) {
	summaries := []string{
		"sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround.",
		"In Exim before 4.99.2, on systems using musl libc (not glibc), an attacker can crash the instance.",
	}
	for _, summary := range summaries {
		candidate := Candidate{
			Kind: KindCVE, Severity: "ALTA", Exposed: true, KEV: true, Summary: summary,
		}
		if got := Decide(candidate, DefaultEPSSThreshold); got != ActionRevisar {
			t.Fatalf("CVE limitada a musl = %q, quiero revisar:\n%s", got, summary)
		}
	}

	for _, summary := range []string{
		"sshd in OpenSSH before 10.6p2 on Linux lacks a workaround.",
		"OpenSSH does not use musl libc in this build, so the issue applies normally.",
	} {
		applicable := Candidate{
			Kind: KindCVE, Severity: "ALTA", Exposed: true, KEV: true, Summary: summary,
		}
		if got := Decide(applicable, DefaultEPSSThreshold); got != ActionActuar {
			t.Fatalf("CVE aplicable = %q, quiero actuar:\n%s", got, summary)
		}
	}

	musl := Candidate{
		Kind: KindCVE, Severity: "ALTA", Exposed: true, KEV: true, Summary: summaries[0],
	}
	report := Build([]Candidate{musl}, LevelAlta, DefaultEPSSThreshold)
	if len(report.Revisar) != 1 || !strings.Contains(report.Revisar[0].ActionReason, "musl") {
		t.Fatalf("la CVE limitada a musl debe explicar el motivo: %+v", report.Revisar)
	}
}

func TestDecideExposicion(t *testing.T) {
	if got := Decide(Candidate{Kind: "telnet", Severity: "alta"}, DefaultEPSSThreshold); got != ActionActuar {
		t.Fatalf("telnet alta = %q, quiero actuar", got)
	}
	if got := Decide(Candidate{Kind: "all-interfaces", Severity: "media"}, DefaultEPSSThreshold); got != ActionRevisar {
		t.Fatalf("exposición media = %q, quiero revisar", got)
	}
}

func TestBuildFiltraYMarcaExcepcionKEV(t *testing.T) {
	candidates := []Candidate{
		{Key: "cve:alta", Kind: KindCVE, Severity: "ALTA", KEV: true, Exposed: true},
		{Key: "cve:media-kev", Kind: KindCVE, Severity: "MEDIA", KEV: true},
		{Key: "cve:media", Kind: KindCVE, Severity: "MEDIA"},
		{Key: "cve:baja", Kind: KindCVE, Severity: "BAJA"},
		{Key: "cve:sin", Kind: KindCVE, Severity: ""},
		{Key: "exposure:alta", Kind: "telnet", Severity: "alta"},
	}

	report := Build(candidates, LevelAlta, DefaultEPSSThreshold)
	if report.LevelLabel != "ALTA" {
		t.Fatalf("etiqueta = %q", report.LevelLabel)
	}
	if len(report.Actuar) != 2 {
		t.Fatalf("actuar = %+v, quiero 2", report.Actuar)
	}
	// La CVE media en KEV se muestra como excepción aunque esté bajo el umbral.
	found := false
	for _, c := range report.Revisar {
		if c.Key == "cve:media-kev" {
			found = true
		}
	}
	if !found {
		t.Fatalf("la CVE media en KEV no aparece en revisar: %+v", report.Revisar)
	}

	if report.HiddenActuar.Total() != 0 {
		t.Fatalf("hidden actuar = %+v", report.HiddenActuar)
	}
	if report.HiddenRevisar.Media != 1 || report.HiddenRevisar.Baja != 1 || report.HiddenRevisar.SinSeveridad != 1 {
		t.Fatalf("hidden revisar = %+v", report.HiddenRevisar)
	}
	if report.Hidden.Total() != 3 {
		t.Fatalf("hidden total = %d, quiero 3", report.Hidden.Total())
	}
}

func TestBuildTodasMuestraSinSeveridad(t *testing.T) {
	candidates := []Candidate{
		{Key: "cve:sin", Kind: KindCVE, Severity: ""},
		{Key: "cve:baja", Kind: KindCVE, Severity: "BAJA"},
	}
	report := Build(candidates, LevelTodas, DefaultEPSSThreshold)
	if len(report.Revisar) != 2 {
		t.Fatalf("revisar = %+v, quiero 2", report.Revisar)
	}
	if report.Hidden.Total() != 0 {
		t.Fatalf("hidden = %+v, quiero 0", report.Hidden)
	}
}

func TestHiddenLine(t *testing.T) {
	hidden := Hidden{Media: 12, Baja: 30, SinSeveridad: 5}
	line := hidden.Line()
	for _, needle := range []string{"12 medias", "30 bajas", "5 sin severidad", "ocultas", "s para cambiar"} {
		if !strings.Contains(line, needle) {
			t.Fatalf("línea = %q, falta %q", line, needle)
		}
	}
	if strings.Contains(hidden.Summary(), "s para cambiar") {
		t.Fatalf("Summary no debe incluir el atajo: %q", hidden.Summary())
	}

	one := Hidden{Media: 1}.Line()
	if !strings.Contains(one, "1 media") || !strings.Contains(one, "oculta") {
		t.Fatalf("singular = %q", one)
	}

	if (Hidden{}).Line() != "" {
		t.Fatal("sin ocultos no debe haber línea")
	}
}

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{
		"critica":  SeverityCritica,
		"HIGH":     SeverityAlta,
		"media":    SeverityMedia,
		"LOW":      SeverityBaja,
		"":         SeverityUnknown,
		"sin dato": SeverityUnknown,
		"rara":     SeverityUnknown,
	}
	for value, want := range cases {
		if got := ParseSeverity(value); got != want {
			t.Fatalf("ParseSeverity(%q) = %v, quiero %v", value, got, want)
		}
	}
}

func TestSeverityLabel(t *testing.T) {
	cases := map[Severity]string{
		SeverityCritica: "CRÍTICA",
		SeverityAlta:    "ALTA",
		SeverityMedia:   "MEDIA",
		SeverityBaja:    "BAJA",
		SeverityUnknown: "S/D",
	}
	for severity, want := range cases {
		if got := severity.Label(); got != want {
			t.Fatalf("%v.Label() = %q, quiero %q", severity, got, want)
		}
	}
}
