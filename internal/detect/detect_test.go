package detect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type call struct {
	name string
	args []string
}

type fakeRunner struct {
	calls []call
	run   func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, call{name: name, args: append([]string{}, args...)})
	return f.run(name, args)
}

func readFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/trivy-report.json")
	if err != nil {
		t.Fatalf("leer fixture: %v", err)
	}
	return data
}

func parseFixture(t *testing.T) *Report {
	t.Helper()
	report, err := Parse(readFixture(t), "rootfs", KindHost)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return report
}

func hasArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func TestParseTraduceCampos(t *testing.T) {
	report := parseFixture(t)
	if report.TrivyVersion != "0.77.0" {
		t.Fatalf("versión = %q", report.TrivyVersion)
	}
	if len(report.Vulnerabilities) != 3 {
		t.Fatalf("vulnerabilidades = %d, quiero 3", len(report.Vulnerabilities))
	}

	first := report.Vulnerabilities[0]
	if first.CVEID != "CVE-2026-1111" {
		t.Errorf("CVEID = %q", first.CVEID)
	}
	if first.Package != "apache2-bin" || first.SourcePackage != "apache2" {
		t.Errorf("paquete = %q fuente = %q", first.Package, first.SourcePackage)
	}
	if first.InstalledVersion != "2.4.71-1~deb13u1" {
		t.Errorf("instalada = %q", first.InstalledVersion)
	}
	if first.FixedVersion != "2.4.72-1~deb13u1" {
		t.Errorf("corrige = %q", first.FixedVersion)
	}
	if first.Severity != "HIGH" || first.SeveritySource != "debian" {
		t.Errorf("severidad = %q fuente = %q", first.Severity, first.SeveritySource)
	}
	if got := first.SeverityBySource["nvd"]; got != "CRITICAL" {
		t.Errorf("severidad nvd = %q, quiero CRITICAL", got)
	}
	if first.Summary != "Apache HTTP Server: request smuggling" {
		t.Errorf("summary = %q", first.Summary)
	}

	second := report.Vulnerabilities[1]
	if second.FixedVersion != "" {
		t.Errorf("corrige de un affected = %q, quiero vacío", second.FixedVersion)
	}
	if second.Summary != "CUPS issue" {
		t.Errorf("summary de descripción = %q", second.Summary)
	}
	if got := DisplaySeverity(second); got != "MEDIA" {
		t.Errorf("DisplaySeverity = %q, quiero MEDIA", got)
	}
}

func TestParseSinResultados(t *testing.T) {
	report, err := Parse([]byte(`{"SchemaVersion":2,"Results":[]}`), "rootfs", KindHost)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(report.Vulnerabilities) != 0 {
		t.Fatalf("vulnerabilidades = %d, quiero 0", len(report.Vulnerabilities))
	}
}

func TestParseJSONInvalido(t *testing.T) {
	if _, err := Parse([]byte(`{`), "rootfs", KindHost); err == nil {
		t.Fatal("Parse aceptó JSON inválido")
	}
}

func TestSourcePackage(t *testing.T) {
	cases := map[string]string{
		"pkg:deb/debian/apache2@2.4.71-1~deb13u1?arch=amd64": "apache2",
		"pkg:rpm/oracle/brotli@1.0.6-3.el8?arch=x86_64":      "brotli",
		"pkg:apk/alpine/busybox@1.36":                        "busybox",
		"pkg:golang/github.com/tianon/gosu@1.17":             "",
		"":                                                   "",
	}
	for purl, want := range cases {
		if got := sourcePackage(purl); got != want {
			t.Errorf("sourcePackage(%q) = %q, quiero %q", purl, got, want)
		}
	}
}

func TestStoreResuelveYCuenta(t *testing.T) {
	report := parseFixture(t)
	store := NewStore([]Report{*report}, func(_ Report, v Vulnerability) string {
		return v.SourcePackage
	})

	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	for product, want := range map[string]int{"apache2": 1, "cups": 1, "gosu": 1} {
		if counts[product].Reviewed != want || counts[product].Affecting != want {
			t.Errorf("counts[%s] = %+v", product, counts[product])
		}
	}

	cves, err := store.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 {
		t.Fatalf("CVEs = %d, quiero 1", len(cves))
	}
	if cves[0].Severity != "ALTA" || cves[0].Status != "afecta" || cves[0].Source != "debian" {
		t.Errorf("CVE = %+v", cves[0])
	}
	if cves[0].FixedVersion != "2.4.72-1~deb13u1" {
		t.Errorf("versión que corrige = %q", cves[0].FixedVersion)
	}
	if cves[0].SeverityBySource["debian"] == "" || cves[0].SeverityBySource["nvd"] == "" {
		t.Errorf("severidad por fuente = %+v", cves[0].SeverityBySource)
	}
}

func TestStoreResolverDeContenedor(t *testing.T) {
	report := parseFixture(t)
	store := NewStore([]Report{*report}, func(Report, Vulnerability) string { return "mysql" })

	cves, err := store.ByProducts(context.Background(), []string{"mysql"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 3 {
		t.Fatalf("CVEs = %d, quiero 3", len(cves))
	}
	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts["mysql"].Affecting != 3 {
		t.Fatalf("counts mysql = %+v", counts["mysql"])
	}
}

func TestStoreCoverYMuestraCero(t *testing.T) {
	store := NewStore(nil, nil)
	store.Cover("mysql", "apache2")
	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if got := counts["mysql"]; got.Reviewed != 0 || got.Affecting != 0 {
		t.Fatalf("counts mysql = %+v", got)
	}
}

func TestStoreSnapshotUsaFechaDeBase(t *testing.T) {
	date := time.Date(2026, 12, 4, 7, 8, 9, 0, time.UTC)
	store := NewStore([]Report{{Kind: KindHost, DatabaseDate: date}}, nil)
	if got := store.Snapshot(); got != "2026-12-04" {
		t.Fatalf("Snapshot = %q", got)
	}
	if !store.DatabaseDate().Equal(date) {
		t.Fatalf("DatabaseDate = %v", store.DatabaseDate())
	}
}

func TestParseDemoFixtures(t *testing.T) {
	cases := []struct {
		path string
		kind string
		min  int
	}{
		{"../../demo/trivy-rootfs.json", KindHost, 1},
		{"../../demo/trivy-image-mysql8.json", KindImage, 1},
	}
	for _, tc := range cases {
		raw, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("leer %s: %v", tc.path, err)
		}
		report, err := Parse(raw, tc.path, tc.kind)
		if err != nil {
			t.Fatalf("Parse %s: %v", tc.path, err)
		}
		if len(report.Vulnerabilities) < tc.min {
			t.Errorf("%s: vulnerabilidades = %d", tc.path, len(report.Vulnerabilities))
		}
		if report.TrivyVersion != PinnedVersion {
			t.Errorf("%s: versión = %q", tc.path, report.TrivyVersion)
		}
	}
}

func writeDBMetadata(t *testing.T, cacheDir string) {
	t.Helper()
	dir := filepath.Join(cacheDir, "db")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("crear caché: %v", err)
	}
	body := `{"Version":2,"UpdatedAt":"2026-12-04T07:08:40Z"}`
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(body), 0o600); err != nil {
		t.Fatalf("escribir metadata: %v", err)
	}
}

func TestScannerRootfsUsaRunnerYFechaDeBase(t *testing.T) {
	fixture := readFixture(t)
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		if name != "trivy" {
			t.Fatalf("comando inesperado: %s", name)
		}
		if hasArg(args, "version") {
			return []byte(`{"Version":"0.77.0"}`), nil
		}
		return fixture, nil
	}}
	cacheDir := t.TempDir()
	writeDBMetadata(t, cacheDir)

	scanner := NewScanner(Options{Runner: runner, CacheDir: cacheDir, SkipVersionCheck: false})
	report, err := scanner.Rootfs(context.Background())
	if err != nil {
		t.Fatalf("Rootfs: %v", err)
	}
	if len(report.Vulnerabilities) != 3 {
		t.Fatalf("vulnerabilidades = %d", len(report.Vulnerabilities))
	}
	if got := report.DatabaseDate.Format("2006-01-02"); got != "2026-12-04" {
		t.Fatalf("fecha de base = %q", got)
	}
	if len(report.Warnings) != 0 {
		t.Fatalf("warnings = %v", report.Warnings)
	}

	var scanArgs []string
	for _, c := range runner.calls {
		if hasArg(c.args, "rootfs") {
			scanArgs = c.args
		}
	}
	for _, want := range []string{"--scanners", "vuln", "--format", "json", "--pkg-types", "os", "--skip-dirs"} {
		if !hasArg(scanArgs, want) {
			t.Errorf("faltó %q en %v", want, scanArgs)
		}
	}
}

func TestScannerSinRedReintentaConCache(t *testing.T) {
	fixture := readFixture(t)
	attempts := 0
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		if hasArg(args, "version") {
			return []byte(`{"Version":"0.77.0"}`), nil
		}
		attempts++
		if hasArg(args, "--skip-db-update") {
			return fixture, nil
		}
		return nil, errors.New("sin red")
	}}
	cacheDir := t.TempDir()
	writeDBMetadata(t, cacheDir)

	scanner := NewScanner(Options{Runner: runner, CacheDir: cacheDir})
	report, err := scanner.Rootfs(context.Background())
	if err != nil {
		t.Fatalf("Rootfs: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("intentos = %d, quiero 2", attempts)
	}
	if len(report.Warnings) == 0 || !strings.Contains(report.Warnings[0], "caché") {
		t.Fatalf("warnings = %v", report.Warnings)
	}
}

func TestScannerRechazaVersionComprometida(t *testing.T) {
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		if hasArg(args, "version") {
			return []byte(`{"Version":"0.69.4"}`), nil
		}
		return readFixture(t), nil
	}}
	scanner := NewScanner(Options{Runner: runner, CacheDir: t.TempDir()})

	_, err := scanner.Rootfs(context.Background())
	if err == nil || !strings.Contains(err.Error(), "GHSA-69fq-xp46-6x23") {
		t.Fatalf("error = %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("llamadas = %d, quiero solo la versión", len(runner.calls))
	}
}

func TestScannerRechazaVersionDistinta(t *testing.T) {
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		return []byte(`{"Version":"0.70.0"}`), nil
	}}
	scanner := NewScanner(Options{Runner: runner, CacheDir: t.TempDir()})

	_, err := scanner.Rootfs(context.Background())
	if err == nil || !strings.Contains(err.Error(), PinnedVersion) {
		t.Fatalf("error = %v", err)
	}
}

func TestScannerImagenUsaPodmanSaveComoFallback(t *testing.T) {
	fixture := readFixture(t)
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		if name == "trivy" && hasArg(args, "version") {
			return []byte(`{"Version":"0.77.0"}`), nil
		}
		if name == "trivy" && hasArg(args, "image") && !hasArg(args, "--input") {
			return nil, errors.New("no podman socket")
		}
		if name == "podman" {
			return nil, nil
		}
		if name == "trivy" && hasArg(args, "--input") {
			return fixture, nil
		}
		return nil, errors.New("inesperado")
	}}
	scanner := NewScanner(Options{Runner: runner, CacheDir: t.TempDir()})

	report, err := scanner.Image(context.Background(), "docker.io/library/mysql:8.0.31")
	if err != nil {
		t.Fatalf("Image: %v", err)
	}
	if report.Target != "docker.io/library/mysql:8.0.31" {
		t.Fatalf("target = %q", report.Target)
	}
	found := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "podman") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v", report.Warnings)
	}
}

func TestScannerSinBinarioDaErrorClaro(t *testing.T) {
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		return nil, errors.New("executable file not found")
	}}
	scanner := NewScanner(Options{Runner: runner, CacheDir: t.TempDir()})

	_, err := scanner.Rootfs(context.Background())
	if err == nil || !strings.Contains(err.Error(), "trivy") {
		t.Fatalf("error = %v", err)
	}
}

func TestFixtureDeImagenTieneResults(t *testing.T) {
	raw, err := os.ReadFile("../../demo/trivy-image-mysql8.json")
	if err != nil {
		t.Skipf("fixture de imagen no disponible: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("json: %v", err)
	}
	if _, ok := doc["Results"]; !ok {
		t.Fatal("el fixture no tiene Results")
	}
}

func TestStoreDeduplicaCVEYConservaLaMejorVersion(t *testing.T) {
	report := Report{Kind: KindHost, Vulnerabilities: []Vulnerability{
		{CVEID: "CVE-2026-1111", Package: "liba", SourcePackage: "apache2", Severity: "HIGH"},
		{CVEID: "CVE-2026-1111", Package: "libb", SourcePackage: "apache2", Severity: "CRITICAL", FixedVersion: "1.2.3"},
	}}
	store := NewStore([]Report{report}, func(_ Report, v Vulnerability) string {
		return v.SourcePackage
	})

	cves, err := store.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 {
		t.Fatalf("CVEs = %d, quiero 1", len(cves))
	}
	if cves[0].Severity != "CRÍTICA" || cves[0].FixedVersion != "1.2.3" {
		t.Fatalf("CVE = %+v", cves[0])
	}
}

func TestParseFormatoInesperado(t *testing.T) {
	for _, body := range []string{`{}`, `null`, `{"otra":"cosa"}`} {
		if _, err := Parse([]byte(body), "rootfs", KindHost); err == nil {
			t.Errorf("Parse aceptó un formato inesperado: %s", body)
		}
	}
}
