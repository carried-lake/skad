package tui

import (
	"strings"
	"testing"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/remediation"
	"github.com/fabian/skad/internal/runtimeenv"
)

func TestEtiquetaEntorno(t *testing.T) {
	cases := []struct {
		name string
		set  func(Model) Model
		want string
	}{
		{
			name: "host Debian",
			set: func(model Model) Model {
				model.distro = discovery.FamilyDebian
				model.packageBackend = "dpkg"
				model.packageSource = discovery.SourceOSRelease
				model.runtime = runtimeenv.Environment{Kind: runtimeenv.KindHost}
				return model
			},
			want: "debian/dpkg · host",
		},
		{
			name: "host Windows",
			set: func(model Model) Model {
				model.distro = discovery.FamilyWindows
				model.packageBackend = "registry"
				model.packageSource = discovery.SourceGOOS
				model.runtime = runtimeenv.Environment{Kind: runtimeenv.KindHost}
				return model
			},
			want: "windows/registry · host",
		},
		{
			name: "fixtures",
			set: func(model Model) Model {
				model.runtime = runtimeenv.Environment{Kind: runtimeenv.KindHost}
				return model
			},
			want: "fixtures/debian · host",
		},
		{
			name: "contenedor podman",
			set: func(model Model) Model {
				model.distro = discovery.FamilyDebian
				model.packageBackend = "dpkg"
				model.packageSource = discovery.SourceOSRelease
				model.runtime = runtimeenv.Environment{Kind: runtimeenv.KindContainer, Runtime: runtimeenv.RuntimePodman}
				return model
			},
			want: "debian/dpkg · contenedor podman",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			model := tc.set(testModel())
			if got := model.packageLabel(); got != tc.want {
				t.Fatalf("etiqueta = %q, quiero %q", got, tc.want)
			}
		})
	}
}

func TestSolucionMuestraContextoYEntorno(t *testing.T) {
	host := priorityTestModel()
	host.packageSource = discovery.SourceOSRelease
	host.runtime = runtimeenv.Environment{Kind: runtimeenv.KindHost}
	host.width, host.height = 140, 40
	view := renderASCII(host.render())
	solution := view[strings.Index(view, "Solución"):]
	if !contains(solution, "debian/dpkg · host") {
		t.Fatalf("la Solución no declara el entorno host:\n%s", view)
	}

	windows := priorityTestModel()
	windows.distro = discovery.FamilyWindows
	windows.packageBackend = "registry"
	windows.packageSource = discovery.SourceGOOS
	windows.runtime = runtimeenv.Environment{Kind: runtimeenv.KindHost}
	windows.candidates = []priority.Candidate{{
		Key: "exposure:telnet:tcp/23", Kind: "telnet", Service: "host",
		Port: "23/todas", Severity: "ALTA",
	}}
	windows.priorityCursor = 0
	windows = windows.classifyForTest()
	windows.width, windows.height = 160, 40
	view = renderASCII(windows.render())
	solution = view[strings.Index(view, "Solución"):]
	if !contains(solution, "Get-NetTCPConnection") {
		t.Fatalf("la Solución Windows no usa PowerShell:\n%s", solution)
	}
	for _, forbidden := range []string{"ss -ltnp", "ufw"} {
		if contains(solution, forbidden) {
			t.Fatalf("la Solución Windows no debe usar %q:\n%s", forbidden, solution)
		}
	}

	container := priorityTestModel()
	container.candidates = []priority.Candidate{{
		Key: "cve:CVE-2026-7777:mysql", Kind: priority.KindCVE, Service: "mysql",
		Port: "3306/todas", CVEID: "CVE-2026-7777", Severity: "ALTA",
		FixedVersion: "8.0.32", Source: "mysql",
	}}
	container.priorityCursor = 0
	container = container.classifyForTest()
	container.width, container.height = 200, 60
	view = renderASCII(container.render())
	solution = view[strings.Index(view, "Solución"):]
	if !contains(solution, "podman") || !contains(solution, "compras-mysql8") {
		t.Fatalf("la Solución del contenedor no usa podman ni el nombre:\n%s", solution)
	}
	for _, forbidden := range []string{"sudo apt", "pacman"} {
		if contains(solution, forbidden) {
			t.Fatalf("la Solución del contenedor no debe usar %q:\n%s", forbidden, solution)
		}
	}
}

func TestSolucionCVEReiniciaUnidadesDelProducto(t *testing.T) {
	model := priorityTestModel()
	model.distro = discovery.FamilyDebian
	model.packageBackend = "dpkg"
	model.packageSource = discovery.SourceOSRelease
	model.runtime = runtimeenv.Environment{Kind: runtimeenv.KindHost}
	model.candidates = []priority.Candidate{{
		Key: "cve:CVE-2020-1472:samba", Kind: priority.KindCVE, Service: "samba",
		CVEID: "CVE-2020-1472", Severity: "CRÍTICA",
		FixedVersion: "2:4.22.12+dfsg-0+deb13u1", Status: "afecta",
		Source: "samba", Units: []string{"nmbd", "smbd"},
	}}
	model.priorityCursor = 0
	model = model.classifyForTest()
	model.width, model.height = 160, 50

	view := renderASCII(model.render())
	solution := view[strings.Index(view, "Solución"):]
	for _, needle := range []string{"sudo systemctl restart nmbd smbd"} {
		if !contains(solution, needle) {
			t.Fatalf("la Solución no usa las unidades detectadas (%q):\n%s", needle, solution)
		}
	}
	if contains(solution, "restart samba") {
		t.Fatalf("la Solución no debe reiniciar el nombre del producto:\n%s", solution)
	}
}

func TestDetalleServicioContenedor(t *testing.T) {
	model := priorityTestModel()
	model.candidates = []priority.Candidate{{
		Key: "cve:CVE-2026-7777:mysql", Kind: priority.KindCVE, Service: "mysql",
		Port: "3306/todas", CVEID: "CVE-2026-7777", Severity: "ALTA",
		FixedVersion: "8.0.32", Source: "mysql",
	}}
	model.priorityCursor = 0
	model = model.classifyForTest()
	model.width, model.height = 200, 60

	view := renderASCII(model.render())
	for _, needle := range []string{"(contenedor)", "compras-mysql8", "docker.io/library/mysql:8.0.31"} {
		if !contains(view, needle) {
			t.Fatalf("detalle sin %q:\n%s", needle, view)
		}
	}
}

func TestObjetivoContenedorPorNombre(t *testing.T) {
	model := priorityTestModel()
	model.candidates = []priority.Candidate{{
		Key: "exposure:telnet:tcp/23", Kind: "telnet",
		Service: "compras-mysql8", Port: "23/todas", Severity: "ALTA",
	}}
	model.priorityCursor = 0
	model = model.classifyForTest()
	model.width, model.height = 160, 50

	candidate, ok := model.selectedCandidate()
	if !ok {
		t.Fatal("sin candidato seleccionado")
	}
	target := remediation.TargetFor(candidate, model.services)
	if !target.Container || target.Name != "compras-mysql8" {
		t.Fatalf("objetivo por nombre = %+v", target)
	}
	view := renderASCII(model.render())
	index := strings.Index(view, "Solución")
	if index < 0 {
		t.Fatalf("sin panel Solución:\n%s", view)
	}
	solution := view[index:]
	if !contains(solution, "podman port") || contains(solution, "ufw") {
		t.Fatalf("Solución del contenedor no usa podman o usa ufw:\n%s", solution)
	}
}

func TestProductoHostYContenedorPrefiereHost(t *testing.T) {
	model := testModel()
	candidate := priority.Candidate{Service: "mysql"}

	target := remediation.TargetFor(candidate, model.services)
	if !target.Container {
		t.Fatalf("el servicio solo vive en un contenedor: %+v", target)
	}
	if target.Name != "compras-mysql8" || target.Image == "" {
		t.Fatalf("el objetivo debe nombrar el contenedor y su imagen: %+v", target)
	}

	model.services = append(model.services, discovery.Service{
		Name: "mysqld", Kind: discovery.KindSystemd, Product: "mysql", Mapped: true,
	})
	if target := remediation.TargetFor(candidate, model.services); target.Container {
		t.Fatalf("con el producto también en host debe preferir host: %+v", target)
	}
}
