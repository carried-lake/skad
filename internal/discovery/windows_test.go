package discovery

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const windowsTestMapping = `{
  "windows": {"label": "Windows", "sources": [], "units": [], "images": [], "ports": [], "catalog": true,
    "cpe": {"vendor": "microsoft", "product": "windows"}},
  "openssh": {"label": "OpenSSH", "sources": ["openssh"], "units": ["ssh", "sshd"], "images": [], "ports": [22], "catalog": false,
    "cpe": {"vendor": "openbsd", "product": "openssh"},
    "windows": {"services": ["sshd"], "executables": ["sshd.exe"], "software": ["OpenSSH for Windows"]}},
  "apache2": {"label": "Apache HTTP Server", "sources": ["apache2"], "units": ["apache2"], "images": [], "ports": [80, 443], "catalog": true,
    "cpe": {"vendor": "apache", "product": "http_server"},
    "windows": {"services": ["Apache2.4"], "executables": ["httpd.exe"], "software": ["Apache HTTP Server"]}}
}`

func TestDetectWindowsPorGOOS(t *testing.T) {
	selection, err := Detect(context.Background(), nil, DetectOptions{
		GOOS:      "windows",
		OSRelease: []byte("ID=debian\n"),
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Family != FamilyWindows {
		t.Fatalf("familia = %q, quiero %q", selection.Family, FamilyWindows)
	}
	if selection.Backend != nil {
		t.Fatalf("backend = %+v, quiero nil en Windows", selection.Backend)
	}
	if selection.Source != SourceGOOS {
		t.Fatalf("origen = %q, quiero %q", selection.Source, SourceGOOS)
	}
}

func TestDetectWindowsPorOverride(t *testing.T) {
	selection, err := Detect(context.Background(), nil, DetectOptions{
		Override:  DistroWindows,
		GOOS:      "linux",
		OSRelease: []byte("ID=debian\n"),
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Family != FamilyWindows || selection.Source != SourceOverride {
		t.Fatalf("selección = %+v, quiero windows por override", selection)
	}
}

func TestDetectWindowsSinFixturesFalla(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("este escenario solo aplica fuera de Windows")
	}
	selection, err := Detect(context.Background(), nil, DetectOptions{
		Override: DistroWindows,
		GOOS:     "linux",
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Family != FamilyWindows {
		t.Fatalf("familia = %q, quiero windows", selection.Family)
	}
	if _, err := DiscoverWindows(context.Background(), &Mapping{}); err == nil {
		t.Fatal("el descubrimiento real fuera de Windows debe fallar")
	}
}

func TestDiscoverWindowsRealFueraDeWindowsFalla(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("corre solo fuera de Windows")
	}
	_, err := DiscoverWindows(context.Background(), &Mapping{})
	if !errors.Is(err, ErrWindowsOnly) {
		t.Fatalf("error = %v, quiero ErrWindowsOnly", err)
	}
	if !strings.Contains(err.Error(), "Windows") {
		t.Fatalf("error poco accionable: %v", err)
	}
}

func loadWindowsMapping(t *testing.T) *Mapping {
	t.Helper()
	mapping, err := LoadMapping(writeMapping(t, windowsTestMapping))
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	return mapping
}

func TestMappingWindowsService(t *testing.T) {
	mapping := loadWindowsMapping(t)
	product, ok := mapping.ProductByWindowsService("sshd")
	if !ok || product.Key != "openssh" {
		t.Fatalf("servicio sshd = %+v/%v, quiero openssh", product, ok)
	}
	if _, ok := mapping.ProductByWindowsService("Spooler"); ok {
		t.Fatal("un servicio sin hints no debe resolverse")
	}
}

func TestMappingWindowsExecutable(t *testing.T) {
	mapping := loadWindowsMapping(t)
	for _, path := range []string{
		`C:\Program Files\OpenSSH\sshd.exe`,
		`C:\Program Files\OpenSSH\SSHD.EXE`,
	} {
		product, ok := mapping.ProductByWindowsExecutable(path)
		if !ok || product.Key != "openssh" {
			t.Fatalf("ejecutable %q = %+v/%v, quiero openssh", path, product, ok)
		}
	}
	if product, ok := mapping.ProductByWindowsExecutable(`C:\Windows\System32\spoolsv.exe`); ok {
		t.Fatalf("ejecutable sin hint resolvió %q", product.Key)
	}
}

func TestMappingWindowsSoftware(t *testing.T) {
	mapping := loadWindowsMapping(t)
	product, ok := mapping.ProductByWindowsSoftware("OpenSSH for Windows")
	if !ok || product.Key != "openssh" {
		t.Fatalf("software = %+v/%v, quiero openssh", product, ok)
	}
	product, ok = mapping.ProductByWindowsSoftware("  openssh   FOR windows ")
	if !ok || product.Key != "openssh" {
		t.Fatalf("alias normalizado = %+v/%v", product, ok)
	}
}

func TestWindowsMappingDemo(t *testing.T) {
	mapping, err := LoadMapping(filepath.Join("..", "..", "demo", "mapping.json"))
	if err != nil {
		t.Fatalf("LoadMapping demo: %v", err)
	}
	if product, ok := mapping.ProductByWindowsService("sshd"); !ok || product.Key != "openssh" {
		t.Fatalf("demo sshd = %+v/%v", product, ok)
	}
	if product, ok := mapping.ProductByWindowsExecutable(`C:\x\httpd.exe`); !ok || product.Key != "apache2" {
		t.Fatalf("demo httpd = %+v/%v", product, ok)
	}
	product, ok := mapping.Product("windows")
	if !ok || product.CPE == nil || product.CPE.Vendor != "microsoft" || product.CPE.Product != "windows" {
		t.Fatalf("producto windows = %+v/%v", product, ok)
	}
}

func sampleWindowsData() WindowsData {
	return WindowsData{
		Host: HostInfo{
			ProductName:    "Windows 11 Pro",
			DisplayVersion: "24H2",
			Build:          "26100.9974",
			Architecture:   "x64",
			Edition:        "Professional",
		},
		Services: []WindowsService{
			{Name: "sshd", DisplayName: "OpenSSH SSH Server", State: "running", ImagePath: `C:\Program Files\OpenSSH\sshd.exe`, PID: 1234},
			{Name: "Spooler", DisplayName: "Print Spooler", State: "running", ImagePath: `C:\Windows\System32\spoolsv.exe`, PID: 4321},
		},
		Software: []WindowsSoftware{
			{Name: "OpenSSH for Windows", Version: "9.5.0.0", Publisher: "Microsoft", InstallLocation: `C:\Program Files\OpenSSH`},
		},
		Listeners: []TCPListener{
			{Port: 22, Address: "0.0.0.0", PID: 1234},
			{Port: 2222, Address: "0.0.0.0", PID: 1235},
			{Port: 445, Address: "192.168.1.10", PID: 9999},
		},
	}
}

func TestDiscoverWindowsConstruyeInventario(t *testing.T) {
	mapping := loadWindowsMapping(t)
	inv, err := DiscoverWindowsWith(context.Background(), sampleWindowsData(), mapping)
	if err != nil {
		t.Fatalf("DiscoverWindowsWith: %v", err)
	}
	if inv.Distro != FamilyWindows || inv.PackageBackend != "registry" || inv.PackageSource != SourceGOOS {
		t.Fatalf("contrato = %q/%q/%q", inv.Distro, inv.PackageBackend, inv.PackageSource)
	}
	if len(inv.Listening) != 3 {
		t.Fatalf("listening = %+v", inv.Listening)
	}

	ssh := findService(inv.All, "sshd")
	if ssh == nil {
		t.Fatal("falta el servicio sshd")
	}
	if ssh.Kind != KindWindowsService || ssh.Product != "openssh" || ssh.Version != "9.5.0.0" {
		t.Fatalf("sshd = %+v", ssh)
	}
	if !ssh.Mapped || ssh.CPE == nil || ssh.CPE.Product != "openssh" {
		t.Fatalf("sshd mapeado = %+v", ssh)
	}
	if len(ssh.Ports) != 1 || ssh.Ports[0] != 22 {
		t.Fatalf("puertos sshd = %+v", ssh.Ports)
	}

	host := findService(inv.All, "windows")
	if host == nil {
		t.Fatal("falta el host windows")
	}
	if host.Kind != KindWindowsHost || host.Product != "windows" || host.Version != "26100.9974" {
		t.Fatalf("host = %+v", host)
	}
	if host.CPE == nil || host.CPE.Vendor != "microsoft" {
		t.Fatalf("cpe host = %+v", host.CPE)
	}
}

func TestWindowsNormalizaNombrePorBuild(t *testing.T) {
	mapping := loadWindowsMapping(t)
	data := sampleWindowsData()
	data.Host.ProductName = "Windows 10 Pro"
	data.Host.DisplayVersion = "25H2"
	data.Host.Build = "26200.8037"

	inv, err := DiscoverWindowsWith(context.Background(), data, mapping)
	if err != nil {
		t.Fatalf("DiscoverWindowsWith: %v", err)
	}
	if inv.OSName != "Windows 11 Pro" || inv.OSVersion != "25H2" {
		t.Fatalf("SO = %q %q, quiero Windows 11 Pro 25H2", inv.OSName, inv.OSVersion)
	}
	host := findService(inv.All, "windows")
	if host == nil || host.Unit != "Windows 11 Pro" {
		t.Fatalf("host = %+v", host)
	}
}

func TestWindows10ConservaNombre(t *testing.T) {
	mapping := loadWindowsMapping(t)
	data := sampleWindowsData()
	data.Host.ProductName = "Windows 10 Pro"
	data.Host.DisplayVersion = "22H2"
	data.Host.Build = "19045.3803"

	inv, err := DiscoverWindowsWith(context.Background(), data, mapping)
	if err != nil {
		t.Fatalf("DiscoverWindowsWith: %v", err)
	}
	if inv.OSName != "Windows 10 Pro" {
		t.Fatalf("os_name = %q, quiero Windows 10 Pro", inv.OSName)
	}
}

func TestWindowsOSExpuesto(t *testing.T) {
	mapping := loadWindowsMapping(t)
	inv, err := DiscoverWindowsWith(context.Background(), sampleWindowsData(), mapping)
	if err != nil {
		t.Fatalf("DiscoverWindowsWith: %v", err)
	}
	host := findService(inv.All, "windows")
	if host == nil || len(host.Listening) != 1 || host.Listening[0].Scope != ScopeTodas {
		t.Fatalf("host expuesto = %+v", host)
	}
	if host.Ports[0] != 22 {
		t.Fatalf("puerto más amplio = %+v", host.Ports)
	}
}

func TestWindowsOSLoopback(t *testing.T) {
	mapping := loadWindowsMapping(t)
	data := sampleWindowsData()
	data.Listeners = []TCPListener{{Port: 22, Address: "127.0.0.1", PID: 1234}}

	inv, err := DiscoverWindowsWith(context.Background(), data, mapping)
	if err != nil {
		t.Fatalf("DiscoverWindowsWith: %v", err)
	}
	host := findService(inv.All, "windows")
	if host == nil {
		t.Fatal("falta el host windows")
	}
	if len(host.Listening) != 0 || len(host.Ports) != 0 {
		t.Fatalf("host solo loopback = %+v", host)
	}
}

func TestWindowsServicioSinMapping(t *testing.T) {
	mapping := loadWindowsMapping(t)
	inv, err := DiscoverWindowsWith(context.Background(), sampleWindowsData(), mapping)
	if err != nil {
		t.Fatalf("DiscoverWindowsWith: %v", err)
	}
	spooler := findService(inv.All, "Spooler")
	if spooler == nil {
		t.Fatal("falta el servicio Spooler")
	}
	if spooler.Mapped || spooler.Product != "" || spooler.CPE != nil {
		t.Fatalf("servicio sin mapping = %+v", spooler)
	}
	if spooler.Kind != KindWindowsService {
		t.Fatalf("kind = %q", spooler.Kind)
	}
}

func TestWindowsPuertosPorPID(t *testing.T) {
	mapping := loadWindowsMapping(t)
	data := sampleWindowsData()
	data.Listeners = []TCPListener{
		{Port: 22, Address: "0.0.0.0", PID: 1234},
		{Port: 22, Address: "192.168.1.10", PID: 1},
		{Port: 2222, Address: "0.0.0.0", PID: 1234},
	}

	inv, err := DiscoverWindowsWith(context.Background(), data, mapping)
	if err != nil {
		t.Fatalf("DiscoverWindowsWith: %v", err)
	}
	ssh := findService(inv.All, "sshd")
	if ssh == nil {
		t.Fatal("falta sshd")
	}
	if len(ssh.Ports) != 1 || ssh.Ports[0] != 22 {
		t.Fatalf("puertos sshd = %+v, quiero solo 22 por PID y mapping", ssh.Ports)
	}
	if len(ssh.Listening) != 1 || ssh.Listening[0].Port != 22 {
		t.Fatalf("listening sshd = %+v", ssh.Listening)
	}
}

func findService(services []Service, name string) *Service {
	for i := range services {
		if services[i].Name == name {
			return &services[i]
		}
	}
	return nil
}

func TestParseWindowsImagePath(t *testing.T) {
	env := map[string]string{"ProgramFiles": `C:\Program Files`, "SystemRoot": `C:\Windows`}
	getenv := func(key string) string { return env[key] }

	cases := []struct {
		raw  string
		want string
	}{
		{`"C:\Program Files\OpenSSH\sshd.exe" -D`, `C:\Program Files\OpenSSH\sshd.exe`},
		{`C:\Windows\System32\svchost.exe -k netsvcs -p`, `C:\Windows\System32\svchost.exe`},
		{`%ProgramFiles%\OpenSSH\sshd.exe`, `C:\Program Files\OpenSSH\sshd.exe`},
		{`%SystemRoot%\System32\drivers\etc`, `C:\Windows\System32\drivers\etc`},
		{`\??\C:\Windows\System32\httpd.exe -k runservice`, `C:\Windows\System32\httpd.exe`},
	}
	for _, tc := range cases {
		if got := parseWindowsImagePath(tc.raw, getenv); got != tc.want {
			t.Errorf("parseWindowsImagePath(%q) = %q, quiero %q", tc.raw, got, tc.want)
		}
	}
}
