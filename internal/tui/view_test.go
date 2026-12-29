package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvecontext"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/store"
)

func renderASCII(value string) string {
	var builder strings.Builder
	writer := &colorprofile.Writer{Forward: &builder, Profile: colorprofile.ASCII}
	_, _ = writer.WriteString(value)
	return ansi.Strip(builder.String())
}

func TestCabeceraMuestraBackend(t *testing.T) {
	model := testModel()
	model.distro = "arch"
	model.packageBackend = "pacman"
	model.packageSource = "os-release"

	view := renderASCII(model.render())
	if !contains(view, "arch/pacman") {
		t.Fatalf("la cabecera no muestra arch/pacman:\n%s", view)
	}
	if contains(view, "fixtures/debian") {
		t.Fatalf("la cabecera no debe decir fixtures/debian:\n%s", view)
	}
}

func TestGolden100x30(t *testing.T) {
	model := priorityTestModel()
	model.width = 100
	model.height = 30

	got := renderASCII(model.render())
	goldenPath := filepath.Join("testdata", "model_100x30.golden")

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
		t.Fatalf("leer golden (ejecuta UPDATE_GOLDEN=1 go test ./tui): %v", err)
	}
	if got != string(want) {
		t.Fatalf("golden distinto\n--- got ---\n%s\n--- want ---\n%s", got, want)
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

func TestGolden80x24(t *testing.T) {
	model := priorityTestModel()
	model.width = 80
	model.height = 24

	got := renderASCII(model.render())
	goldenPath := filepath.Join("testdata", "model_80x24.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatalf("escribir golden: %v", err)
		}
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("leer golden (ejecuta UPDATE_GOLDEN=1 go test ./internal/tui): %v", err)
	}
	if got != string(want) {
		t.Fatalf("golden 80x24 distinto\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	if lines := strings.Count(strings.TrimRight(got, "\n"), "\n") + 1; lines != 24 {
		t.Fatalf("alto = %d líneas, quiero 24", lines)
	}
	for i, line := range strings.Split(got, "\n") {
		if width := len([]rune(line)); width > 80 {
			t.Fatalf("línea %d mide %d, máximo 80", i+1, width)
		}
	}
}

func TestVistaPriorizadaMuestraListasYDetalle(t *testing.T) {
	model := priorityTestModel()
	view := renderASCII(model.render())

	for _, needle := range []string{
		"ACTUAR (2)", "REVISAR (1)", "CVE-2026-0002", "KEV",
		"Acción: Actuar", "1 media · 1 baja ocultas (s para cambiar)",
	} {
		if !contains(view, needle) {
			t.Fatalf("vista priorizada sin %q:\n%s", needle, view)
		}
	}
}

func TestDetallePriorizadoMuestraSolucion(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 140, 40

	view := renderASCII(model.render())
	resumen := strings.Index(view, "Resumen")
	solucion := strings.Index(view, "Solución")
	if resumen < 0 || solucion < 0 || solucion < resumen {
		t.Fatalf("falta la sección Solución debajo de Resumen:\n%s", view)
	}
	for _, needle := range []string{"2.4.67-1", "sudo apt install --only-upgrade apache2"} {
		if !strings.Contains(view[solucion:], needle) {
			t.Fatalf("Solución sin %q:\n%s", needle, view)
		}
	}
}

func TestPanelSolucionSiempreVisible(t *testing.T) {
	model := priorityTestModel()
	model.candidates = []priority.Candidate{{
		Key: "cve:CVE-2026-123158:openssh", Kind: priority.KindCVE,
		Service: "openssh", CVEID: "CVE-2026-123158", Severity: "ALTA",
		FixedVersion: "9.9p2-1", Source: "osv",
		Summary: "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used " +
			"without PAM, lacks a workaround for a password authentication bypass " +
			"related to misinterpretation of whether a string is a password hash.",
	}}
	model.priorityCursor = 0
	model = model.classifyForTest()
	model.width, model.height = 74, 30

	solutionText := func(view string) string {
		solutionW, _ := model.bottomPanelWidths()
		var partes []string
		start := false
		for _, line := range strings.Split(view, "\n") {
			if !start {
				start = strings.Contains(line, "Solución")
				if !start {
					continue
				}
			}
			runes := []rune(line)
			if len(runes) < solutionW || runes[0] != '│' {
				continue
			}
			partes = append(partes, string(runes[2:solutionW-1]))
		}
		return strings.Join(strings.Fields(strings.Join(partes, " ")), " ")
	}

	// Sin tab ni j: la solución debe estar en pantalla.
	view := renderASCII(model.render())
	solucion := strings.Index(view, "Solución")
	if solucion < 0 {
		t.Fatalf("la solución no es visible sin teclas:\n%s", view)
	}
	texto := solutionText(view)
	for _, needle := range []string{
		"Actualizar openssh a 9.9p2-1.",
		"sudo apt update",
	} {
		if !strings.Contains(texto, needle) {
			t.Fatalf("panel Solución sin %q:\n%s", needle, view)
		}
	}
	model, _ = updateKey(t, model, "tab")
	model, _ = updateKey(t, model, "tab")
	for i := 0; i < 6; i++ {
		model, _ = updateKey(t, model, "pgdown")
		view = renderASCII(model.render())
		texto += " " + solutionText(view)
	}
	for _, needle := range []string{
		"sudo apt install --only-upgrade openssh",
		"Verifica la versión instalada.",
		"sudo systemctl restart openssh",
	} {
		if !strings.Contains(texto, needle) {
			t.Fatalf("panel Solución sin %q tras desplazar:\n%s", needle, view)
		}
	}
}

func TestDetalleYPopupExplicanMotivoMusl(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 120, 40
	model.candidates = []priority.Candidate{{
		Key: "cve:CVE-2026-123158:openssh", Kind: priority.KindCVE,
		Service: "openssh", CVEID: "CVE-2026-123158", Severity: "ALTA",
		Exposed: true, KEV: true, FixedVersion: "9.9p2-1", Source: "osv",
		Summary: "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround.",
	}}
	model.priorityCursor = 0
	model = model.classifyForTest()
	detail := renderASCII(model.render())
	for _, needle := range []string{"Estado: no aplica", "Motivo:", "musl", "glibc"} {
		if !strings.Contains(detail, needle) {
			t.Fatalf("detalle sin %q:\n%s", needle, detail)
		}
	}
	if strings.Contains(detail, "Estado: afecta") {
		t.Fatalf("detalle no debe decir afecta junto al motivo:\n%s", detail)
	}
	model, _ = updateKey(t, model, "enter")
	popup := renderASCII(model.render())
	for _, needle := range []string{"Estado: no aplica", "Motivo:", "musl", "glibc"} {
		if !strings.Contains(popup, needle) {
			t.Fatalf("ficha sin %q:\n%s", needle, popup)
		}
	}
}

func TestDetalleExposicionMuestraPasos(t *testing.T) {
	model := priorityTestModel()
	for i, candidate := range model.visibleCandidates() {
		if candidate.Kind == "telnet" {
			model.priorityCursor = i
		}
	}
	model = model.clampPriority()
	model.width, model.height = 140, 40

	view := renderASCII(model.render())
	solucion := strings.Index(view, "Solución")
	if solucion < 0 {
		t.Fatalf("el hallazgo de Telnet no muestra Solución:\n%s", view)
	}
	for _, needle := range []string{"sport = :23", "Verifica que el puerto ya no escucha"} {
		if !strings.Contains(view[solucion:], needle) {
			t.Fatalf("Solución de Telnet sin %q:\n%s", needle, view[solucion:])
		}
	}

	model.distro = "arch"
	model.packageBackend = "pacman"
	model.priorityCursor = 0
	model = model.clampPriority()
	view = renderASCII(model.render())
	if !strings.Contains(view, "sudo pacman -Syu") {
		t.Fatalf("el detalle no usa la familia del host:\n%s", view)
	}
}

func TestDetalleSinRecomendacion(t *testing.T) {
	model := priorityTestModel()
	model.candidates = []priority.Candidate{{
		Key: "exposure:desconocido", Kind: "desconocido", Severity: "ALTA",
	}}
	model.priorityCursor = 0
	model = model.classifyForTest()
	model.width, model.height = 100, 30

	view := renderASCII(model.render())
	if !contains(view, "Solución") {
		t.Fatalf("falta la sección Solución:\n%s", view)
	}
	if !contains(view, "sin recomendación disponible") {
		t.Fatalf("el detalle debe avisar que no hay recomendación:\n%s", view)
	}
}

func TestPrioridadCVEKEVConSeveridad(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 120, 40
	model.sources = []store.Source{
		{Name: store.CacheKEV, UpdatedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)},
		{Name: store.CacheEPSS, UpdatedAt: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)},
	}
	epss := 0.99389
	model.candidates = []priority.Candidate{
		{
			Key: "cve:CVE-2026-0001:apache2", Kind: priority.KindCVE,
			Service: "apache2", CVEID: "CVE-2026-0001", Severity: "ALTA",
			Exposed: true, KEV: true, FixedVersion: "2.4.99-1", Source: "apache2",
		},
		{
			Key: "cve:CVE-2020-1472:samba", Kind: priority.KindCVE,
			Service: "samba", Port: "445/todas", CVEID: "CVE-2020-1472",
			Severity: "CRÍTICA", SeverityBySource: map[string]string{"circl": "CRITICAL"},
			Exposed: true, KEV: true, EPSS: &epss,
			FixedVersion: "2:4.22.12+dfsg-0+deb13u1", Summary: "Zerologon", Source: "samba",
		},
	}
	model.priorityCursor = 0
	model = model.classifyForTest()
	candidates := model.visibleCandidates()
	if len(candidates) == 0 || candidates[0].CVEID != "CVE-2020-1472" {
		t.Fatalf("la severidad resuelta no ordenó primero: %+v", candidates)
	}
	model.priorityCursor = 0
	model = model.clampPriority()

	view := renderASCII(model.render())
	for _, needle := range []string{"CVE-2020-1472", "CRÍTICA", "KEV", "circl"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("la vista sin %q:\n%s", needle, view)
		}
	}
	if strings.Contains(view, "S/D") {
		t.Fatalf("la vista con severidad resuelta no debe decir S/D:\n%s", view)
	}
	row := renderASCII(model.renderCVERow(catalog.CVE{
		CVEID: "CVE-2020-1472", Product: "samba", Severity: "CRÍTICA",
		FixedVersion: "2:4.22.12+dfsg-0+deb13u1", KEV: true, Status: "afecta",
		Summary: "Zerologon",
	}, false, 60))
	if !strings.Contains(row, "CRÍTICA") || strings.Contains(row, "S/D") {
		t.Fatalf("fila de detalle sin severidad completa: %q", row)
	}

	model, _ = updateKey(t, model, "enter")
	popup := renderASCII(model.render())
	for _, needle := range []string{"CVE-2020-1472", "CRÍTICA", "KEV: sí"} {
		if !strings.Contains(popup, needle) {
			t.Fatalf("popup sin %q:\n%s", needle, popup)
		}
	}
	if strings.Contains(popup, "S/D") {
		t.Fatalf("popup con severidad resuelta no debe decir S/D:\n%s", popup)
	}
	model, _ = updateKey(t, model, "esc")

	sinDato := priorityTestModel()
	sinDato.width, sinDato.height = 120, 40
	sinDato.candidates = []priority.Candidate{{
		Key: "cve:CVE-2020-1472:samba", Kind: priority.KindCVE,
		Service: "samba", CVEID: "CVE-2020-1472", Severity: "sin dato",
		Exposed: true, KEV: true, FixedVersion: "2:4.22.12+dfsg-0+deb13u1",
		Summary: "Zerologon", Source: "samba",
	}}
	sinDato.priorityCursor = 0
	sinDato = sinDato.classifyForTest()
	view = renderASCII(sinDato.render())
	if !strings.Contains(view, "sin dato") {
		t.Fatalf("sin fuente debe conservar sin dato:\n%s", view)
	}
	if strings.Contains(view, "CRÍTICA") {
		t.Fatalf("sin fuente no debe inventar severidad:\n%s", view)
	}
}

func TestAyudaCompletaSinTruncar(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 194, 58
	model.help = true
	help := renderASCII(model.render())
	for _, needle := range []string{"Prioridad", "Inventario", "Cambios", "Tecnologías", "Agente", "CRÍTICA", "ALTA", "MEDIA", "BAJA", "TODAS"} {
		if !strings.Contains(help, needle) {
			t.Fatalf("ayuda sin %q:\n%s", needle, help)
		}
	}
	if strings.Contains(help, "…") || strings.Contains(help, ". . .") {
		t.Fatalf("ayuda truncada con puntos suspensivos:\n%s", help)
	}

	plainHelp := strings.Join(strings.Fields(renderASCII(strings.Join(model.helpBodyLines(model.helpContentWidth()), "\n"))), " ")
	for _, needle := range []string{
		"filtrar por nombre o producto (solo pestaña Inventario)",
		"ver todas las unidades al alternar relevantes (solo pestaña Inventario)",
		"rotar severidad mínima CRÍTICA → ALTA → MEDIA → BAJA → TODAS (solo pestaña Prioridad)",
		"en WATCHLIST descarta la encuesta",
		"editar la WATCHLIST y abrir la encuesta (solo pestaña Tecnologías)",
	} {
		if !strings.Contains(plainHelp, needle) {
			t.Fatalf("la ayuda no refleja el alcance %q:\n%s", needle, plainHelp)
		}
	}
	for _, view := range []viewMode{viewPriority, viewInventory, viewChanges, viewTechnologies, viewAgents} {
		for _, item := range footerItems(view) {
			if strings.TrimSpace(item.help) == "" {
				t.Fatalf("el botón %q (%v) no tiene descripción para la ayuda", item.label, view)
			}
		}
	}

	model.width, model.height = 80, 24
	initial := renderASCII(model.render())
	for i, line := range strings.Split(strings.TrimRight(initial, "\n"), "\n") {
		if width := len([]rune(line)); width > 80 {
			t.Fatalf("ayuda 80x24: línea %d mide %d: %q", i+1, width, line)
		}
	}
	if len(strings.Split(strings.TrimRight(initial, "\n"), "\n")) > 24 {
		t.Fatalf("la ayuda ocupa más que la terminal:\n%s", initial)
	}
	for i := 0; i < 6; i++ {
		model, _ = updateKey(t, model, "pgdown")
	}
	if model.helpOffset == 0 {
		t.Fatal("pgdown no desplazó la ayuda")
	}
	scrolled := renderASCII(model.render())
	if !strings.Contains(scrolled, "salir") {
		t.Fatalf("la ayuda desplazada no alcanzó la última fila:\n%s", scrolled)
	}
	for i, line := range strings.Split(strings.TrimRight(scrolled, "\n"), "\n") {
		if width := len([]rune(line)); width > 80 {
			t.Fatalf("ayuda desplazada: línea %d mide %d: %q", i+1, width, line)
		}
	}

	for _, keyName := range []string{"esc", "?", "q"} {
		copyModel := model
		copyModel.help = true
		copyModel.helpOffset = 0
		copyModel, _ = updateKey(t, copyModel, keyName)
		if copyModel.help {
			t.Fatalf("%s no cerró la ayuda", keyName)
		}
	}
}

func TestTitulosCoherentes(t *testing.T) {
	model := testModel()
	for _, view := range []viewMode{viewPriority, viewInventory, viewChanges, viewTechnologies, viewAgents} {
		model.view = view
		header := renderASCII(model.renderHeader())
		if !strings.Contains(header, "SKAD") || strings.Contains(header, "INVENTARIO LOCAL") {
			t.Fatalf("cabecera de %v con título incoherente:\n%s", view, header)
		}
	}

	loading := NewModel(context.Background(), Options{Hostname: "demo-host"})
	loading.width, loading.height = 100, 30
	loadingView := renderASCII(loading.render())
	if !strings.Contains(loadingView, "SKAD") || strings.Contains(loadingView, "INVENTARIO LOCAL") {
		t.Fatalf("pantalla de carga sin SKAD:\n%s", loadingView)
	}

	tiny := testModel()
	tiny.width, tiny.height = 40, 10
	tinyView := renderASCII(tiny.render())
	if !strings.Contains(tinyView, "SKAD") || strings.Contains(tinyView, "INVENTARIO LOCAL") {
		t.Fatalf("aviso de terminal chica sin SKAD:\n%s", tinyView)
	}

	priority := priorityTestModel()
	priority.width, priority.height = 120, 40
	priorityView := renderASCII(priority.render())
	for _, needle := range []string{"ACTUAR", "REVISAR", "Acción: Actuar"} {
		if !strings.Contains(priorityView, needle) {
			t.Fatalf("Prioridad sin %q:\n%s", needle, priorityView)
		}
	}
	for _, forbidden := range []string{"ACTUAR AHORA", "REVISAR DESPUÉS", "Actuar ahora", "Revisar después"} {
		if strings.Contains(priorityView, forbidden) {
			t.Fatalf("Prioridad conserva el título viejo %q:\n%s", forbidden, priorityView)
		}
	}

	changes := priorityTestModel()
	changes.view = viewChanges
	changesView := renderASCII(changes.render())
	if !strings.Contains(changesView, "CAMBIOS") || strings.Contains(changesView, "NOVEDADES") {
		t.Fatalf("panel de Cambios con título incoherente:\n%s", changesView)
	}

	survey := surveyModel(&fakeWatchlist{})
	surveyView := renderASCII(survey.render())
	if !strings.Contains(surveyView, "WATCHLIST") || strings.Contains(surveyView, "ENCUESTA DE INICIO") {
		t.Fatalf("encuesta con título incoherente:\n%s", surveyView)
	}

	context := priorityTestModel()
	contextView := renderASCII(context.render())
	if !strings.Contains(contextView, "Noticias") || strings.Contains(contextView, " Contexto ") {
		t.Fatalf("panel de contexto con título incoherente:\n%s", contextView)
	}
}

func TestFilaPrioridadIDCompleto(t *testing.T) {
	candidates := make([]priority.Candidate, 0, 5)
	for i := 1; i <= 5; i++ {
		candidates = append(candidates, priority.Candidate{
			Key:  fmt.Sprintf("cve:CVE-2026-%04d:apache2", i),
			Kind: priority.KindCVE, Service: "apache2", Port: "443/todas",
			CVEID: fmt.Sprintf("CVE-2026-%04d", i), Severity: "ALTA",
			Exposed: true, KEV: true, FixedVersion: "2.4.99-1",
		})
	}
	model := priorityTestModel()
	model.candidates = candidates
	model.priorityCursor = 0
	model = model.classifyForTest()
	model.width, model.height = 80, 24

	view := renderASCII(model.render())
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("CVE-2026-%04d", i)
		if strings.Count(view, id) < 1 {
			t.Fatalf("la fila priorizada en 80x24 perdió el ID %s:\n%s", id, view)
		}
	}
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(line, "CVE-2026-") && strings.Contains(line, "…") {
			t.Fatalf("fila priorizada con ID truncado:\n%s", view)
		}
	}

	row := renderASCII(model.renderPriorityRow(candidates[0], false, 32))
	for _, needle := range []string{"CVE-2026-0001", "ALTA", "KEV"} {
		if !strings.Contains(row, needle) {
			t.Fatalf("la fila angosta perdió %q: %q", needle, row)
		}
	}
	if len([]rune(row)) > 32 {
		t.Fatalf("fila angosta mide %d: %q", len([]rune(row)), row)
	}
	if strings.Contains(row, "443/todas") {
		t.Fatalf("la fila angosta debe omitir el puerto antes que el ID: %q", row)
	}
}

func TestLayoutPrioridadProporcional(t *testing.T) {
	for _, size := range [][2]int{{194, 58}, {120, 40}, {100, 30}, {80, 24}} {
		model := priorityTestModel()
		model.width, model.height = size[0], size[1]
		bodyH := model.bodyHeight()
		topH, bottomH, show := model.priorityLayout(bodyH)
		if !show || topH <= bottomH || bottomH < 5 || topH+bottomH != bodyH {
			t.Fatalf("%dx%d layout top=%d bottom=%d show=%v body=%d", size[0], size[1], topH, bottomH, show, bodyH)
		}
		view := renderASCII(model.render())
		if !strings.Contains(view, "Solución") || !strings.Contains(view, "Noticias") {
			t.Fatalf("%dx%d no muestra Solución y Noticias:\n%s", size[0], size[1], view)
		}

		model.candidates[0].Summary = strings.Repeat("texto largo ", 60)
		model.contexts = map[string]contextState{
			"CVE-2026-0002": {
				hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "titular", Points: 1}}},
			},
		}
		model = model.classifyForTest()
		topAfter, bottomAfter, showAfter := model.priorityLayout(model.bodyHeight())
		if topAfter != topH || bottomAfter != bottomH || showAfter != show {
			t.Fatalf("%dx%d las alturas cambian con el contenido: %d/%d/%v vs %d/%d/%v",
				size[0], size[1], topH, bottomH, show, topAfter, bottomAfter, showAfter)
		}
	}
}

func TestRelevantesIncluyenHallazgosPriorizados(t *testing.T) {
	bundle, err := inventory.Load(context.Background(), inventory.Options{
		MappingPath: "../../demo/mapping.json",
		CatalogPath: "../../demo/catalog.json",
		FixturePath: "../../demo/host-fixtures.json",
		Fixtures:    true,
		Exposure: &exposure.Options{
			Keys:   exposure.NoKeys{},
			Access: exposure.NoAccess{},
		},
	})
	if err != nil {
		t.Fatalf("Load fixtures: %v", err)
	}
	defer bundle.Close()

	model := NewModel(context.Background(), Options{Hostname: "demo-host"})
	model.width, model.height = 100, 30
	model = model.withInventory(bundle)
	model.view = viewInventory

	found := false
	for _, service := range model.visibleServices() {
		if service.Name == "telnetd" {
			found = true
		}
	}
	if !found {
		t.Fatalf("telnetd no está en relevantes: %+v", model.visibleServices())
	}

	model, _ = updateKey(t, model, "/")
	for _, r := range "tel" {
		model, _ = updateKey(t, model, string(r))
	}
	model, _ = updateKey(t, model, "enter")
	matches := 0
	for _, service := range model.visibleServices() {
		if service.Name == "telnetd" {
			matches++
		}
	}
	if len(model.visibleServices()) != 1 || matches != 1 {
		t.Fatalf("filtro en relevantes duplicó u omitió telnetd: %+v", model.visibleServices())
	}

	custom := discovery.Service{Name: "customd", Product: "customprod", Mapped: false}
	sinHallazgo := discovery.Service{Name: "cron", Mapped: false}
	model.filter = ""
	model.services = append(model.services, custom, sinHallazgo)
	model.candidates = append(model.candidates, priority.Candidate{
		Key: "exposure:telnet:customprod", Kind: exposure.KindTelnet,
		Service: "customprod", Severity: exposure.SeverityAlta,
	})
	model = model.classifyForTest()
	model = model.clamp()

	relevant := make(map[string]bool)
	for _, service := range model.visibleServices() {
		relevant[service.Name] = true
	}
	if !relevant["customd"] {
		t.Fatalf("servicio sin mapping con hallazgo priorizado no está en relevantes: %+v", model.visibleServices())
	}
	if relevant["cron"] {
		t.Fatalf("servicio sin mapping ni hallazgo aparece en relevantes: %+v", model.visibleServices())
	}

	model, _ = updateKey(t, model, "a")
	all := make(map[string]bool)
	for _, service := range model.visibleServices() {
		all[service.Name] = true
	}
	if !all["cron"] {
		t.Fatalf("cron no aparece al activar a: %+v", model.visibleServices())
	}
}

func TestDetallePrioridadEstadoDelCatalogo(t *testing.T) {
	model := priorityTestModel()
	model.cves[0].Status = "no_afecta"
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].Status = ""
		}
	}
	model = model.classifyForTest()
	candidateIndex := -1
	for i, candidate := range model.visibleCandidates() {
		if candidate.CVEID == "CVE-2026-0002" {
			candidateIndex = i
		}
	}
	if candidateIndex < 0 {
		t.Fatal("falta CVE-2026-0002 en Prioridad")
	}
	model.priorityCursor = candidateIndex
	model = model.clampPriority()

	view := renderASCII(model.render())
	if strings.Contains(view, "Estado: afecta") || !strings.Contains(view, "Estado: no afecta") {
		t.Fatalf("el detalle debe mostrar el estado real del catálogo:\n%s", view)
	}

	opts := commandsOptions(t)
	opts.CatalogPath = writeTemp(t, "catalog.json", `{
	  "snapshot": "2026-12-03",
	  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 2, "affecting": 1}],
	  "cves": [
	    {"cve_id": "CVE-2026-93546", "product": "apache2", "severity": "ALTA", "summary": "no afecta", "fixed_version": "2.4.67-1", "status": "no_afecta", "source": "apache2"},
	    {"cve_id": "CVE-2026-0002", "product": "apache2", "severity": "ALTA", "summary": "afecta", "fixed_version": "2.4.68-1", "status": "afecta", "source": "apache2"}
	  ]
	}`)
	bundle, err := inventory.Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()
	tuiModel := NewModel(context.Background(), Options{Hostname: "demo-host"})
	tuiModel.width, tuiModel.height = 100, 30
	tuiModel = tuiModel.withInventory(bundle)

	jsonKeys := make(map[string]bool)
	for _, candidate := range append(append([]priority.Candidate{}, bundle.Output().Priority.Actuar...), bundle.Output().Priority.Revisar...) {
		jsonKeys[candidate.Key] = true
	}
	tuiKeys := make(map[string]bool)
	for _, candidate := range tuiModel.visibleCandidates() {
		tuiKeys[candidate.Key] = true
	}
	if len(jsonKeys) != len(tuiKeys) {
		t.Fatalf("claves JSON=%v TUI=%v", jsonKeys, tuiKeys)
	}
	for key := range jsonKeys {
		if !tuiKeys[key] {
			t.Fatalf("clave %q está en JSON y no en la TUI: %v", key, tuiKeys)
		}
	}
	if jsonKeys["cve:CVE-2026-93546:apache2"] || !jsonKeys["cve:CVE-2026-0002:apache2"] {
		t.Fatalf("claves priorizadas = %v", jsonKeys)
	}
}

func TestDetallePriorizadoSeDesplaza(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 80, 20
	if before := renderASCII(model.render()); !contains(before, "Acción:") {
		t.Fatalf("el test necesita el inicio del detalle visible:\n%s", before)
	}

	model, _ = updateKey(t, model, "tab")
	if model.focus != focusDetail {
		t.Fatal("tab no llevó el foco al detalle")
	}
	for i := 0; i < 6; i++ {
		model, _ = updateKey(t, model, "j")
	}
	if model.detailOffset == 0 {
		t.Fatal("j no modificó detailOffset")
	}
	if after := renderASCII(model.render()); contains(after, "Acción:") {
		t.Fatalf("el detalle no se desplazó:\n%s", after)
	}
}

func TestCambioDeHallazgoReiniciaScroll(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 80, 20
	model, _ = updateKey(t, model, "tab")
	for i := 0; i < 6; i++ {
		model, _ = updateKey(t, model, "j")
	}
	if model.detailOffset == 0 {
		t.Fatal("el test necesita un detalle desplazado")
	}

	model, _ = updateKey(t, model, "esc")
	if model.focus != focusServices {
		t.Fatal("esc no volvió a la lista")
	}
	model, _ = updateKey(t, model, "j")
	if model.detailOffset != 0 {
		t.Fatalf("detailOffset = %d tras cambiar de hallazgo, quiero 0", model.detailOffset)
	}
}

func TestFooterConFocoEnDetalleMuestraDesplazar(t *testing.T) {
	model := priorityTestModel()
	if footer := renderASCII(strings.Join(model.footerLines(), "\n")); !contains(footer, "mover") {
		t.Fatalf("con foco en la lista el footer debe decir mover:\n%s", footer)
	}

	model, _ = updateKey(t, model, "tab")
	footer := renderASCII(strings.Join(model.footerLines(), "\n"))
	if !contains(footer, "desplazar") {
		t.Fatalf("con foco en el detalle el footer debe decir desplazar:\n%s", footer)
	}
	if contains(footer, "mover") {
		t.Fatalf("el footer no debe decir mover con foco en el detalle:\n%s", footer)
	}

	model.help = true
	help := renderASCII(model.render())
	if !contains(help, "desplaza") {
		t.Fatalf("la ayuda debe explicar el desplazamiento del detalle:\n%s", help)
	}
}

func TestExcepcionKEVVisibleBajoUmbral(t *testing.T) {
	model := priorityTestModel()
	view := renderASCII(model.render())
	if !contains(view, "CVE-2025-0001") {
		t.Fatalf("la CVE media en KEV debe verse con nivel ALTA:\n%s", view)
	}
	if contains(view, "all-interfaces") {
		t.Fatalf("la exposición media debe quedar oculta con nivel ALTA:\n%s", view)
	}
}

func TestTeclaSRotaSeveridad(t *testing.T) {
	model := priorityTestModel()
	model, _ = updateKey(t, model, "s")
	if model.level != priority.LevelMedia {
		t.Fatalf("nivel = %v, quiero MEDIA", model.level)
	}
	view := renderASCII(model.render())
	if !contains(view, "severidad ≥ MEDIA") {
		t.Fatalf("la cabecera no refleja el nivel:\n%s", view)
	}
	if !contains(view, "1 baja oculta") {
		t.Fatalf("la línea de ocultos no se recalculó:\n%s", view)
	}

	for i := 0; i < 3; i++ {
		model, _ = updateKey(t, model, "s")
	}
	if model.level != priority.LevelCritica {
		t.Fatalf("rotación final = %v, quiero CRÍTICA", model.level)
	}
}

func TestVistaNovedadesMuestraDiff(t *testing.T) {
	model := priorityTestModel()
	model.diff = &history.Diff{
		HasPrevious:    true,
		PreviousScanID: 7,
		New: []history.Change{{
			Key: "cve:CVE-2026-0002:apache2", Kind: "cve", Service: "apache2",
			State: history.State{Severity: "ALTA"},
		}},
		Resolved: []history.Change{},
		Changed:  []history.Change{},
	}
	model, _ = updateKey(t, model, "n")
	if model.view != viewChanges {
		t.Fatal("n no abrió la vista de novedades")
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"CAMBIOS", "Escaneo anterior #7", "nuevos=1", "CVE-2026-0002"} {
		if !contains(view, needle) {
			t.Fatalf("novedades sin %q:\n%s", needle, view)
		}
	}

	model, _ = updateKey(t, model, "esc")
	if model.view != viewPriority {
		t.Fatal("esc no cerró las novedades")
	}
}

func TestVistaInventarioConAtajoV(t *testing.T) {
	model := priorityTestModel()
	model, _ = updateKey(t, model, "v")
	if model.view != viewInventory {
		t.Fatal("v no abrió la vista de inventario")
	}
	view := renderASCII(model.render())
	if !contains(view, "SERVICIOS · relevantes (3)") {
		t.Fatalf("vista de inventario inesperada:\n%s", view)
	}
	model, _ = updateKey(t, model, "v")
	if model.view != viewPriority {
		t.Fatal("v no volvió a la vista priorizada")
	}
}

func TestDetalleMuestraSeveridadPorFuenteYVersionQueCorrige(t *testing.T) {
	model := priorityTestModel()
	model.candidates[0].SeverityBySource = map[string]string{"debian": "ALTA", "nvd": "CRÍTICA"}
	model = model.classifyForTest()
	view := renderASCII(model.render())
	for _, needle := range []string{"debian: ALTA", "nvd: CRÍTICA", "Versión corregida: 2.4.67-1"} {
		if !contains(view, needle) {
			t.Fatalf("detalle sin %q:\n%s", needle, view)
		}
	}
}

func TestVistaCargando(t *testing.T) {
	model := NewModel(context.Background(), Options{Hostname: "demo-host"})
	model.width, model.height = 100, 30
	view := model.render()
	if !contains(view, "Descubriendo servicios") {
		t.Fatalf("vista de carga inesperada:\n%s", view)
	}
}

func TestVistaSinMapeoYSinCatalogo(t *testing.T) {
	model := testModel()

	// cron es la unidad sin mapeo (cuarta fila con "a").
	model.all = true
	model.cursor = 3
	model = model.clamp()
	view := renderASCII(model.render())
	if !contains(view, "sin mapeo") {
		t.Fatalf("falta sin mapeo:\n%s", view)
	}
	if !contains(view, "Estado: — · sin mapeo") {
		t.Fatalf("el estado sin mapeo no usa —:\n%s", view)
	}

	// El contenedor mysql está mapeado pero no tiene catálogo.
	model.cursor = 2
	model = model.clamp()
	view = renderASCII(model.render())
	if !contains(view, "sin catálogo") {
		t.Fatalf("falta sin catálogo:\n%s", view)
	}
}

func TestDetalleMuestraAmbitoDeEscucha(t *testing.T) {
	model := testModel()
	model.services[0].Ports = []int{80}
	model.services[0].Listening = []discovery.ListeningPort{{
		Port: 80, Scope: discovery.ScopeTodas, Addresses: []string{"0.0.0.0"},
	}}

	view := renderASCII(model.render())
	if !contains(view, "Puertos: 80 (todas)") {
		t.Fatalf("el detalle no muestra el ámbito:\n%s", view)
	}
}

func TestVistaSinCVEs(t *testing.T) {
	model := testModel()
	model.cves = nil
	view := model.render()
	if !contains(view, "Sin CVEs en el catálogo") {
		t.Fatalf("falta el vacío de CVEs:\n%s", view)
	}
}

func TestVistaFiltroSinResultados(t *testing.T) {
	model := testModel()
	model.filter = "zzz"
	model = model.clamp()
	view := model.render()
	if !contains(view, "sin resultados") {
		t.Fatalf("falta sin resultados:\n%s", view)
	}
	if !contains(view, "ningún servicio seleccionado") {
		t.Fatalf("el detalle debería estar vacío:\n%s", view)
	}
}

func TestVistaTerminalChica(t *testing.T) {
	model := testModel()
	model.width, model.height = 40, 10
	view := model.render()
	if !contains(view, "demasiado chica") {
		t.Fatalf("falta aviso de terminal chica:\n%s", view)
	}
}

func TestPopupYAyuda(t *testing.T) {
	model := testModel()
	cve := model.cves[0]
	model.popup = &cve
	view := model.render()
	for _, needle := range []string{"CVE-2026-0002", "Versión corregida", "2.4.67-1", "esc cerrar"} {
		if !contains(view, needle) {
			t.Fatalf("popup sin %q:\n%s", needle, view)
		}
	}

	model.popup = nil
	model.help = true
	view = model.render()
	for _, needle := range []string{"AYUDA", "tab", "filtrar", "0/N significa"} {
		if !contains(view, needle) {
			t.Fatalf("ayuda sin %q:\n%s", needle, view)
		}
	}
}

func TestBannerSinBase(t *testing.T) {
	model := testModel()
	if !contains(model.render(), "sin base de datos") {
		t.Fatalf("falta banner de fixtures:\n%s", model.render())
	}

	model.source = inventory.SourceNone
	model.warnings = nil
	if contains(model.render(), "sin base de datos") {
		t.Fatalf("sin catálogo ni warnings no debe aparecer el banner:\n%s", model.render())
	}

	model.warnings = []string{"base de datos no disponible: connection refused"}
	view := model.render()
	if !contains(view, "connection refused") {
		t.Fatalf("el banner debe mostrar el warning:\n%s", view)
	}
}

func TestHeaderReflejaTotales(t *testing.T) {
	model := testModel()
	view := renderASCII(model.render())
	for _, needle := range []string{"3/4 relevantes", "0 afectan", "467 revisadas", "snapshot 2026-12-03 (fixtures)"} {
		if !contains(view, needle) {
			t.Fatalf("cabecera sin %q:\n%s", needle, view)
		}
	}
}

func TestCabeceraYDetalleMuestranFechasDeFuentes(t *testing.T) {
	model := testModel()
	model.sources = []store.Source{
		{Name: "kev", UpdatedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)},
		{Name: "epss", UpdatedAt: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)},
		{Name: store.CacheCSIRT, UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"KEV 2026-12-03", "EPSS 2026-12-04", "CSIRT 2026-12-01", "Fuentes: KEV 2026-12-03 · EPSS 2026-12-04 · CSIRT 2026-12-01"} {
		if !contains(view, needle) {
			t.Fatalf("faltan las fechas de fuentes %q:\n%s", needle, view)
		}
	}
}

func TestFilaYPopupMarcanKEVYEPSS(t *testing.T) {
	model := testModel()
	epss := 0.99957
	percentile := 0.99974
	model.cves[0].KEV = true
	model.cves[0].KEVDateAdded = "2025-05-01"
	model.cves[0].EPSS = &epss
	model.cves[0].EPSSPercentile = &percentile
	model.sources = []store.Source{
		{Name: "kev", UpdatedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)},
		{Name: "epss", UpdatedAt: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)},
	}

	view := renderASCII(model.render())
	if !contains(view, "KEV 2.4.67-1") {
		t.Fatalf("la fila no marca KEV:\n%s", view)
	}

	cve := model.cves[0]
	model.popup = &cve
	view = renderASCII(model.render())
	for _, needle := range []string{"KEV: sí · alta 2025-05-01", "EPSS: 0.99957", "percentil 0.99974"} {
		if !contains(view, needle) {
			t.Fatalf("popup sin %q:\n%s", needle, view)
		}
	}
}

func TestPopupSinFuenteNoAfirmaSinExplotacion(t *testing.T) {
	model := testModel()
	cve := model.cves[0]
	model.popup = &cve
	view := renderASCII(model.render())
	if contains(view, "KEV: no") || contains(view, "sin explotación") {
		t.Fatalf("no debe afirmar que no hay explotación sin fuente:\n%s", view)
	}
}

func TestVistaPriorizadaNoColorYResize(t *testing.T) {
	for _, size := range [][2]int{{120, 32}, {80, 24}, {60, 14}} {
		model := priorityTestModel()
		model.width, model.height = size[0], size[1]
		model = model.clamp()
		view := renderASCII(model.render())
		if !contains(view, "HALLAZGOS") {
			t.Fatalf("%dx%d sin panel de hallazgos:\n%s", size[0], size[1], view)
		}
		if size[1] >= 24 && (!contains(view, "ACTUAR") || !contains(view, "REVISAR")) {
			t.Fatalf("%dx%d sin listas priorizadas:\n%s", size[0], size[1], view)
		}
		lines := strings.Split(strings.TrimRight(view, "\n"), "\n")
		if len(lines) != size[1] {
			t.Fatalf("alto en %dx%d = %d líneas, quiero %d", size[0], size[1], len(lines), size[1])
		}
		for i, line := range lines {
			if width := len([]rune(line)); width > size[0] {
				t.Fatalf("%dx%d: línea %d mide %d", size[0], size[1], i+1, width)
			}
		}
	}

	model := priorityTestModel()
	model.width, model.height = 40, 10
	if !contains(model.render(), "demasiado chica") {
		t.Fatalf("40x10 no muestra el aviso de tamaño:\n%s", model.render())
	}
}

func TestViewNoCortaConAnchosRaros(t *testing.T) {
	for _, size := range [][2]int{{60, 14}, {80, 24}, {120, 32}, {200, 60}} {
		model := testModel()
		model.width, model.height = size[0], size[1]
		view := renderASCII(model.render())
		lines := strings.Split(strings.TrimRight(view, "\n"), "\n")
		if len(lines) != size[1] {
			t.Fatalf("alto en %dx%d = %d líneas, quiero %d", size[0], size[1], len(lines), size[1])
		}
		for i, line := range lines {
			if width := len([]rune(line)); width > size[0] {
				t.Fatalf("%dx%d: línea %d mide %d", size[0], size[1], i+1, width)
			}
		}
	}
}

func TestResizeConservaLaVista(t *testing.T) {
	model := testModel()
	for _, size := range [][2]int{{120, 32}, {80, 24}, {40, 10}, {120, 32}} {
		next, _ := model.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		model = next.(Model)
		if model.width != size[0] || model.height != size[1] {
			t.Fatalf("tamaño = %dx%d, quiero %dx%d", model.width, model.height, size[0], size[1])
		}
		view := renderASCII(model.render())
		if view == "" {
			t.Fatalf("vista vacía tras resize a %dx%d", size[0], size[1])
		}
	}
}

func TestNoColorConservaInformacion(t *testing.T) {
	model := testModel()
	model.width, model.height = 80, 24
	view := renderASCII(model.render())
	for _, needle := range []string{
		"SKAD", "demo-host", "0 afectan", "467 revisadas",
		"apache2", "0/261", "Apache HTTP Server", "Estado: 0 afectan / 261 revisadas",
	} {
		if !contains(view, needle) {
			t.Fatalf("sin color falta %q:\n%s", needle, view)
		}
	}
}

func TestFooterConTeclasYEtiquetas(t *testing.T) {
	model := testModel()
	view := renderASCII(model.render())
	for _, needle := range []string{"[j/k] mover", "[tab] panel", "[enter] abrir", "[a] ver todas", "[?] ayuda", "[q] salir"} {
		if !contains(view, needle) {
			t.Fatalf("footer sin %q:\n%s", needle, view)
		}
	}
}

func TestDetalleMuestraHallazgosDeExposicion(t *testing.T) {
	model := testModel()
	model.findings = []exposure.Finding{
		{
			ID: "exposure:telnet:apache2", Kind: exposure.KindTelnet,
			Severity: exposure.SeverityAlta, Service: "apache2",
			Evidence: "ss: 0.0.0.0:23 (todas)",
		},
		{
			ID: "exposure:ssh-unused:bob", Kind: exposure.KindSSHUnused,
			Severity: exposure.SeverityMedia, Service: exposure.ServiceHost,
			Evidence: "authorized_keys /home/bob/.ssh/authorized_keys · línea 2020",
			Source:   "lastlog",
		},
	}

	view := renderASCII(model.render())
	for _, needle := range []string{"Exposición (2)", "Telnet", "SSH sin uso", "lastlog", "0.0.0.0:23"} {
		if !contains(view, needle) {
			t.Fatalf("el detalle no muestra %q:\n%s", needle, view)
		}
	}
}

func TestHeaderCuentaHallazgosDeExposicion(t *testing.T) {
	model := testModel()
	model.findings = []exposure.Finding{{ID: "exposure:telnet:tcp/23", Kind: exposure.KindTelnet, Severity: exposure.SeverityAlta}}

	view := renderASCII(model.render())
	if !contains(view, "1 exposición") {
		t.Fatalf("la cabecera no cuenta la exposición:\n%s", view)
	}
}
