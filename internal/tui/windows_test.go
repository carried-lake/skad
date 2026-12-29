package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/runtimeenv"
	"github.com/fabian/skad/internal/store"
)

func TestPackageLabelWindows(t *testing.T) {
	model := testModel()
	model.distro = discovery.FamilyWindows
	model.packageBackend = "registry"
	model.packageSource = discovery.SourceGOOS

	if got := model.packageLabel(); got != "windows/registry · host" {
		t.Fatalf("etiqueta = %q, quiero windows/registry · host", got)
	}
}

func TestPackageLabelFixturesWindows(t *testing.T) {
	model := testModel()
	model.distro = discovery.FamilyWindows
	model.packageSource = discovery.SourceFixtures

	if got := model.packageLabel(); got != "fixtures/windows · host" {
		t.Fatalf("etiqueta = %q, quiero fixtures/windows · host", got)
	}
}

func windowsServiceModel(service discovery.Service) Model {
	host := runtimeenv.Environment{Kind: runtimeenv.KindHost}
	model := NewModel(context.Background(), Options{Hostname: "win-lab", RuntimeEnv: &host})
	inv := &discovery.Inventory{
		Snapshot:       "2026-12-06",
		Distro:         discovery.FamilyWindows,
		PackageBackend: "registry",
		PackageSource:  discovery.SourceGOOS,
		Services:       []discovery.Service{service},
		All:            []discovery.Service{service},
		Totals:         discovery.Totals{Services: 1, All: 1, Mapped: 1, Reviewed: service.Reviewed, Affecting: service.CVEs},
	}
	bundle := &inventory.Bundle{
		Inventory: inv,
		Snapshot:  inv.Snapshot,
		Source:    inventory.SourceMSRC,
		Sources: []store.Source{
			{Name: inventory.SourceMSRC, UpdatedAt: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)},
		},
	}
	model = model.withInventory(bundle)
	model.view = viewInventory
	model.width = 100
	model.height = 30
	return model
}

func windowsSSHDService() discovery.Service {
	return discovery.Service{
		Name:    "sshd",
		Kind:    discovery.KindWindowsService,
		Version: "9.5.0.0",
		Product: "openssh",
		Label:   "OpenSSH",
		Ports:   []int{22},
		Unit:    `C:\Program Files\OpenSSH\sshd.exe`,
		Mapped:  true,
		Catalog: false,
	}
}

func windowsHostService() discovery.Service {
	return discovery.Service{
		Name:     "windows",
		Kind:     discovery.KindWindowsHost,
		Version:  "26100.1500",
		Product:  "windows",
		Label:    "Windows",
		Ports:    []int{22},
		Unit:     "Windows 11 Pro",
		CVEs:     1,
		Reviewed: 1,
		Mapped:   true,
		Catalog:  true,
	}
}

func TestDetalleServicioWindows(t *testing.T) {
	model := windowsServiceModel(windowsSSHDService())
	view := renderASCII(model.render())

	if !strings.Contains(view, "Servicio:") {
		t.Fatalf("el detalle no muestra Servicio:\n%s", view)
	}
	if !strings.Contains(view, `C:\Program Files\OpenSSH\sshd.exe`) {
		t.Fatalf("el detalle no muestra el ejecutable:\n%s", view)
	}
	if strings.Contains(view, "Unidad:") {
		t.Fatalf("el detalle Windows no debe usar Unidad:\n%s", view)
	}
}

func TestDetalleHostWindows(t *testing.T) {
	model := windowsServiceModel(windowsHostService())
	view := renderASCII(model.render())

	if !strings.Contains(view, "Host:") || !strings.Contains(view, "Windows 11 Pro") {
		t.Fatalf("el detalle del host no muestra Host:\n%s", view)
	}
	if strings.Contains(view, "Unidad:") {
		t.Fatalf("el detalle del host no debe usar Unidad:\n%s", view)
	}
	if !strings.Contains(view, "MSRC") {
		t.Fatalf("el detalle no muestra la fuente MSRC:\n%s", view)
	}
}

func TestBannerMSRCNoDisponible(t *testing.T) {
	model := windowsServiceModel(windowsHostService())
	model.warnings = []string{"MSRC no disponible: sin red; el host queda sin datos de CVEs"}

	view := renderASCII(model.render())
	if !strings.Contains(view, "MSRC") {
		t.Fatalf("el banner no explica MSRC:\n%s", view)
	}
}

func TestBannerMuestraTodosLosWarnings(t *testing.T) {
	model := windowsServiceModel(windowsHostService())
	model.warnings = []string{
		"MSRC no disponible: GET https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability: HTTP 403: Service unavailable",
		"SSH: registro de seguridad 4624 no disponible; la revisión quedó incompleta",
	}

	view := renderASCII(model.render())
	msrcLine, sshLine := -1, -1
	for index, line := range strings.Split(view, "\n") {
		if strings.Contains(line, "MSRC no disponible") {
			msrcLine = index
		}
		if strings.Contains(line, "SSH: registro de seguridad 4624") {
			sshLine = index
		}
	}
	if msrcLine < 0 || sshLine < 0 {
		t.Fatalf("faltan warnings visibles (msrc=%d ssh=%d):\n%s", msrcLine, sshLine, view)
	}
	if msrcLine == sshLine {
		t.Fatalf("los warnings deben ir en líneas distintas:\n%s", view)
	}
	if model.bannerHeight() != 2 {
		t.Fatalf("bannerHeight = %d, quiero 2", model.bannerHeight())
	}
	wantBody := model.height - model.headerHeight() - 2 - model.footerHeight()
	if model.bodyHeight() != wantBody {
		t.Fatalf("bodyHeight = %d, quiero %d", model.bodyHeight(), wantBody)
	}
}

func TestBannerUnWarningUnaLinea(t *testing.T) {
	model := windowsServiceModel(windowsHostService())
	model.warnings = []string{"base de datos no disponible: connection refused"}

	view := renderASCII(model.render())
	if !strings.Contains(view, "connection refused") {
		t.Fatalf("falta el warning:\n%s", view)
	}
	if model.bannerHeight() != 1 {
		t.Fatalf("bannerHeight = %d, quiero 1", model.bannerHeight())
	}
}

func TestDetalleWindowsSinMSRC(t *testing.T) {
	host := windowsHostService()
	host.Catalog = false
	host.CVEs = 0
	host.Reviewed = 0

	model := windowsServiceModel(host)
	model.warnings = []string{"MSRC no disponible: sin red; el host queda sin datos de CVEs"}

	view := renderASCII(model.render())
	if !strings.Contains(strings.ToLower(view), "sin datos") {
		t.Fatalf("el detalle no declara sin datos:\n%s", view)
	}
}

func TestGoldenWindows100x30(t *testing.T) {
	bundle, err := inventory.Load(context.Background(), inventory.Options{
		MappingPath:        "../../demo/mapping.json",
		WindowsFixturePath: "../../demo/windows-fixtures.json",
		MSRCFixturePath:    "../../demo/msrc-fixtures.json",
		Fixtures:           true,
		Distro:             discovery.DistroWindows,
		Exposure:           &exposure.Options{},
		Host:               "win-lab",
		ScannedAt:          time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("inventory.Load: %v", err)
	}
	defer bundle.Close()

	model := NewModel(context.Background(), Options{Hostname: "win-lab"})
	model = model.withInventory(bundle)
	model.width = 100
	model.height = 30

	got := renderASCII(model.render())
	goldenPath := filepath.Join("testdata", "model_windows_100x30.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("crear testdata: %v", err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatalf("escribir golden: %v", err)
		}
	}

	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("leer golden (ejecuta UPDATE_GOLDEN=1 go test ./internal/tui): %v", err)
	}
	if got != string(want) {
		t.Fatalf("golden Windows distinto\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}

	if lines := strings.Count(strings.TrimRight(got, "\n"), "\n") + 1; lines != 30 {
		t.Fatalf("alto = %d líneas, quiero 30", lines)
	}
	for i, line := range strings.Split(got, "\n") {
		if width := len([]rune(line)); width > 100 {
			t.Fatalf("línea %d mide %d, máximo 100", i+1, width)
		}
	}
}
