package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvecontext"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/watchapp"
	"github.com/fabian/skad/internal/watchlist"
)

func keyMsg(value string) tea.KeyPressMsg {
	switch value {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	default:
		runes := []rune(value)
		return tea.KeyPressMsg{Code: runes[0], Text: value}
	}
}

func testBundle() *inventory.Bundle {
	services := []discovery.Service{
		{
			Name: "apache2", Kind: discovery.KindSystemd, Version: "2.4.66-1",
			Product: "apache2", Label: "Apache HTTP Server", Ports: []int{80},
			CVEs: 0, Reviewed: 261, Unit: "apache2.service", Mapped: true, Catalog: true,
		},
		{
			Name: "smbd", Kind: discovery.KindSystemd, Version: "2:4.22.11+dfsg-1",
			Product: "samba", Label: "Samba", Ports: []int{139, 445},
			CVEs: 0, Reviewed: 206, Unit: "smbd.service", Mapped: true, Catalog: true,
		},
		{
			Name: "compras-mysql8", Kind: discovery.KindContainer, Version: "8.0.31",
			Product: "mysql", Label: "MySQL", Ports: []int{},
			CVEs: 0, Reviewed: 0, Image: "docker.io/library/mysql:8.0.31", Mapped: true, Catalog: false,
		},
		{
			Name: "cron", Kind: discovery.KindSystemd, Version: "3.0-1",
			Unit: "cron.service", Ports: []int{},
		},
	}

	inv := &discovery.Inventory{
		Snapshot:       "2026-12-03",
		Distro:         discovery.FamilyDebian,
		PackageBackend: "dpkg",
		PackageSource:  discovery.SourceFixtures,
		Services:       append([]discovery.Service{}, services[:3]...),
		All:            services,
		Totals:         discovery.Totals{Services: 3, All: 4, Mapped: 3, Reviewed: 467, Affecting: 0},
	}
	return &inventory.Bundle{
		Inventory: inv,
		Snapshot:  inv.Snapshot,
		Source:    inventory.SourceFixtures,
		Candidates: []priority.Candidate{
			{
				Key: "cve:CVE-2026-0002:apache2", Kind: priority.KindCVE,
				Service: "apache2", Port: "443/todas", CVEID: "CVE-2026-0002",
				Severity: "ALTA", Exposed: true, KEV: true,
				FixedVersion: "2.4.67-1", Summary: "Fallo de ejemplo en Apache",
				Source: "apache2",
			},
			{
				Key: "cve:CVE-2025-0001:apache2", Kind: priority.KindCVE,
				Service: "apache2", Port: "443/todas", CVEID: "CVE-2025-0001",
				Severity: "MEDIA", Exposed: true, KEV: true,
				FixedVersion: "2.4.66-1", Summary: "Otro fallo de ejemplo",
				Source: "apache2",
			},
			{
				Key: "exposure:telnet:tcp/23", Kind: "telnet",
				Service: "host", Port: "23/todas", Severity: "alta",
				Evidence: "ss: 0.0.0.0:23 (todas)",
			},
			{
				Key: "cve:CVE-2024-1234:samba", Kind: priority.KindCVE,
				Service: "samba", Port: "445/todas", CVEID: "CVE-2024-1234", Severity: "BAJA",
				FixedVersion: "2:4.22.12+dfsg-1", Summary: "Fallo de ejemplo en Samba",
				Source: "samba",
			},
			{
				Key: "exposure:all-interfaces:smbd", Kind: "all-interfaces",
				Service: "samba", Severity: "media", Evidence: "0.0.0.0:445 (todas)",
			},
		},
	}
}

func testModel() Model {
	m := NewModel(context.Background(), Options{Hostname: "demo-host"})
	m = m.withInventory(testBundle())
	m.cves = []catalog.CVE{
		{
			CVEID: "CVE-2026-0002", Product: "apache2", Severity: "ALTA",
			Summary: "Fallo de ejemplo en Apache", FixedVersion: "2.4.67-1",
			Status: "no_afecta", Source: "apache2",
		},
		{
			CVEID: "CVE-2025-0001", Product: "apache2", Severity: "MEDIA",
			Summary: "Otro fallo de ejemplo", FixedVersion: "2.4.66-1",
			Status: "no_afecta", Source: "apache2",
		},
		{
			CVEID: "CVE-2024-1234", Product: "samba", Severity: "BAJA",
			Summary: "Fallo de ejemplo en Samba", FixedVersion: "2:4.22.12+dfsg-1",
			Status: "no_afecta", Source: "samba",
		},
	}
	m.width = 100
	m.height = 30
	m.view = viewInventory
	return m
}

// priorityTestModel arranca en la pantalla principal de hallazgos priorizados.
func priorityTestModel() Model {
	m := testModel()
	m.view = viewPriority
	m = m.classifyForTest()
	return m
}

func updateKey(t *testing.T, model Model, value string) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := model.Update(keyMsg(value))
	typed, ok := next.(Model)
	if !ok {
		t.Fatalf("Update devolvió %T, quiero Model", next)
	}
	return typed, cmd
}

func TestScrollDentroDelPanelPriorizado(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 80, 20
	for i := 0; i < 25; i++ {
		model.candidates = append(model.candidates, priority.Candidate{
			Key: fmt.Sprintf("cve:CVE-2026-%04d:apache2", i), Kind: priority.KindCVE,
			Service: "apache2", Port: "443/todas", CVEID: fmt.Sprintf("CVE-2026-%04d", i),
			Severity: "MEDIA", Exposed: true, KEV: true,
		})
	}
	model = model.classifyForTest()

	for i := 0; i < 15; i++ {
		model, _ = updateKey(t, model, "j")
	}
	if model.priorityCursor != 15 {
		t.Fatalf("cursor = %d, quiero 15", model.priorityCursor)
	}
	if model.priorityOffset == 0 {
		t.Fatal("el panel no hizo scroll")
	}

	selected := model.visibleCandidates()[model.priorityCursor]
	if !contains(renderASCII(model.render()), selected.CVEID) {
		t.Fatalf("la fila seleccionada %s no está visible", selected.CVEID)
	}
}

func TestPopupEstadoCoincideConDetalle(t *testing.T) {
	model := priorityTestModel()
	model.cves = nil
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].Status = "no_afecta"
		}
	}
	model = model.classifyForTest()
	for i, candidate := range model.visibleCandidates() {
		if candidate.CVEID == "CVE-2026-0002" {
			model.priorityCursor = i
		}
	}
	model = model.clampPriority()

	model, _ = updateKey(t, model, "enter")
	if model.popup == nil {
		t.Fatal("enter no abrió el popup de la CVE")
	}
	popup := renderASCII(model.render())
	if strings.Contains(popup, "Estado: afecta") || !strings.Contains(popup, "Estado: no afecta") {
		t.Fatalf("popup con estado incoherente:\n%s", popup)
	}

	model, _ = updateKey(t, model, "esc")
	detail := renderASCII(model.render())
	if strings.Contains(detail, "Estado: afecta") || !strings.Contains(detail, "Estado: no afecta") {
		t.Fatalf("detalle no coincide con el popup:\n%s", detail)
	}
}

func TestTabRecorreCuatroPanelesYDesplaza(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 100, 30
	model.opts.Context = &fakeContextLoader{}
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{
				{Title: "Titular uno", Points: 10, Comments: 2},
				{Title: "Titular dos", Points: 20, Comments: 3},
				{Title: "Titular tres", Points: 30, Comments: 4},
			}},
			nvd: cvecontext.NVDResult{References: []cvecontext.Reference{
				{URL: "https://example.com/ref-1", Source: "vendor"},
				{URL: "https://example.com/ref-2", Source: "vendor"},
				{URL: "https://example.com/ref-3", Source: "vendor"},
				{URL: "https://example.com/ref-4", Source: "vendor"},
				{URL: "https://example.com/ref-5", Source: "vendor"},
				{URL: "https://example.com/ref-6", Source: "vendor"},
				{URL: "https://example.com/ref-ultima", Source: "vendor"},
			}},
		},
	}
	model = model.clampPriority()

	model, _ = updateKey(t, model, "tab")
	if model.focus != focusDetail {
		t.Fatalf("tab 1 focus = %v, quiero detalle", model.focus)
	}
	model, _ = updateKey(t, model, "j")
	if model.detailOffset == 0 {
		t.Fatal("j en Detalle no desplazó el texto")
	}
	model, _ = updateKey(t, model, "tab")
	if model.focus != focusSolution {
		t.Fatalf("tab 2 focus = %v, quiero Solución", model.focus)
	}
	model, _ = updateKey(t, model, "j")
	if model.solutionOffset == 0 {
		t.Fatal("j en Solución no desplazó el texto")
	}
	model, _ = updateKey(t, model, "tab")
	if model.focus != focusContext {
		t.Fatalf("tab 3 focus = %v, quiero Contexto", model.focus)
	}
	initial := renderASCII(model.render())
	if strings.Contains(initial, "ref-ultima") {
		t.Fatalf("el test necesita que la última referencia NVD esté oculta:\n%s", initial)
	}
	cursor := model.priorityCursor
	model, _ = updateKey(t, model, "j")
	if model.contextOffset == 0 || model.priorityCursor != cursor {
		t.Fatalf("j en Contexto debe desplazar el panel, no la lista: offset=%d cursor=%d/%d",
			model.contextOffset, model.priorityCursor, cursor)
	}
	encontrada := false
	for i := 0; i < 20 && !encontrada; i++ {
		model, _ = updateKey(t, model, "pgdown")
		encontrada = strings.Contains(renderASCII(model.render()), "ref-ultima")
	}
	if !encontrada {
		t.Fatalf("pgdown en Contexto no alcanzó las referencias NVD ocultas:\n%s", renderASCII(model.render()))
	}
	footer := renderASCII(strings.Join(model.footerLines(), "\n"))
	if !strings.Contains(footer, "desplazar") || strings.Contains(footer, "mover") {
		t.Fatalf("el pie en Contexto debe indicar desplazar:\n%s", footer)
	}

	model, _ = updateKey(t, model, "tab")
	if model.focus != focusServices {
		t.Fatalf("tab 4 focus = %v, quiero la lista de hallazgos", model.focus)
	}
	model.detailOffset, model.solutionOffset, model.contextOffset = 2, 2, 2
	model, _ = updateKey(t, model, "j")
	if model.detailOffset != 0 || model.solutionOffset != 0 || model.contextOffset != 0 {
		t.Fatalf("cambiar de hallazgo no reinició offsets: %d/%d/%d",
			model.detailOffset, model.solutionOffset, model.contextOffset)
	}

	inventory := testModel()
	inventory, _ = updateKey(t, inventory, "tab")
	if inventory.focus != focusDetail {
		t.Fatalf("tab en Inventario focus = %v, quiero detalle", inventory.focus)
	}
	inventory, _ = updateKey(t, inventory, "tab")
	if inventory.focus != focusServices {
		t.Fatalf("segundo tab en Inventario focus = %v, quiero lista", inventory.focus)
	}

	technologies := testModel()
	technologies.view = viewTechnologies
	technologies, _ = updateKey(t, technologies, "tab")
	if technologies.focus != focusDetail {
		t.Fatalf("tab en Tecnologías focus = %v, quiero detalle", technologies.focus)
	}
	technologies, _ = updateKey(t, technologies, "tab")
	if technologies.focus != focusServices {
		t.Fatalf("segundo tab en Tecnologías focus = %v, quiero lista", technologies.focus)
	}
}

func TestPaginacionPrioridadReversible(t *testing.T) {
	for _, size := range [][2]int{{100, 58}, {80, 24}} {
		model := priorityTestModel()
		model.width, model.height = size[0], size[1]
		model.level = priority.LevelTodas
		model.candidates = make([]priority.Candidate, 0, 58)
		for i := 0; i < 58; i++ {
			model.candidates = append(model.candidates, priority.Candidate{
				Key:      fmt.Sprintf("cve:CVE-2026-%04d:apache2", i),
				Kind:     priority.KindCVE,
				Service:  "apache2",
				CVEID:    fmt.Sprintf("CVE-2026-%04d", i),
				Severity: []string{"CRÍTICA", "ALTA", "MEDIA", "BAJA", "sin dato"}[i%5],
				Exposed:  true,
			})
		}
		model.priorityCursor = 0
		model.priorityOffset = 0
		model = model.classifyForTest()
		page := model.priorityPageSize()
		if page <= 0 || page >= 58 {
			t.Fatalf("%dx%d página = %d", size[0], size[1], page)
		}

		model, _ = updateKey(t, model, "pgdown")
		if model.priorityCursor != page {
			t.Fatalf("%dx%d pgdown cursor = %d, quiero %d", size[0], size[1], model.priorityCursor, page)
		}
		model, _ = updateKey(t, model, "pgup")
		if model.priorityCursor != 0 {
			t.Fatalf("%dx%d pgdown+pgup dejó cursor %d, quiero 0", size[0], size[1], model.priorityCursor)
		}

		model.candidates[0].Summary = strings.Repeat("detalle largo ", 80)
		model.contexts = map[string]contextState{
			model.candidates[0].CVEID: {
				hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "titular"}}},
			},
		}
		model = model.classifyForTest()
		if got := model.priorityPageSize(); got != page {
			t.Fatalf("%dx%d la página cambió con el contenido: %d -> %d", size[0], size[1], page, got)
		}
	}
}

func TestResizeConservaSeleccionYAvisaPanelesOcultos(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 120, 40
	model.candidates = make([]priority.Candidate, 0, 30)
	for i := 0; i < 30; i++ {
		model.candidates = append(model.candidates, priority.Candidate{
			Key:      fmt.Sprintf("cve:CVE-2026-%04d:apache2", i),
			Kind:     priority.KindCVE,
			Service:  "apache2",
			Port:     "443/todas",
			CVEID:    fmt.Sprintf("CVE-2026-%04d", i),
			Severity: "ALTA",
			Exposed:  true,
			KEV:      true,
		})
	}
	model.priorityCursor = 15
	model = model.classifyForTest()
	model = model.clampPriority()
	selected, ok := model.selectedCandidate()
	if !ok {
		t.Fatal("sin hallazgo seleccionado")
	}

	resize := func(w, h int) {
		t.Helper()
		next, _ := model.Update(tea.WindowSizeMsg{Width: w, Height: h})
		model = next.(Model)
	}
	visibleSelection := func(label string) {
		t.Helper()
		row := model.priorityRowIndex(model.priorityCursor)
		rows := model.priorityPanelRows()
		if row < model.priorityOffset || row >= model.priorityOffset+rows {
			t.Fatalf("%s: fila %d fuera de la ventana %d..%d", label, row, model.priorityOffset, model.priorityOffset+rows-1)
		}
		got, ok := model.selectedCandidate()
		if !ok || got.Key != selected.Key {
			t.Fatalf("%s: selección cambió de %q a %q", label, selected.Key, got.Key)
		}
	}

	resize(80, 24)
	visibleSelection("80x24")

	model, _ = updateKey(t, model, "tab")
	model, _ = updateKey(t, model, "tab")
	model, _ = updateKey(t, model, "tab")
	if model.focus != focusContext {
		t.Fatalf("no se enfocó Contexto antes del resize: %v", model.focus)
	}
	resize(60, 14)
	if _, _, show := model.priorityLayout(model.bodyHeight()); show {
		t.Fatal("60x14 no debería mostrar la fila inferior")
	}
	if model.focus == focusContext || model.focus == focusSolution {
		t.Fatalf("el foco quedó en un panel oculto: %v", model.focus)
	}
	view := renderASCII(model.render())
	if !strings.Contains(view, "ocultos") || !strings.Contains(view, "agrandá") {
		t.Fatalf("60x14 no avisa de los paneles ocultos:\n%s", view)
	}
	visibleSelection("60x14")

	resize(120, 40)
	if _, _, show := model.priorityLayout(model.bodyHeight()); !show {
		t.Fatal("al volver a 120x40 deben reaparecer los paneles")
	}
	if !strings.Contains(renderASCII(model.render()), "Solución") {
		t.Fatal("Solución no reapareció al restaurar el tamaño")
	}
	visibleSelection("120x40 restaurado")
}

func TestCambiosDesplazaEn80x14(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 80, 14
	model.view = viewChanges
	model.diff = &history.Diff{
		HasPrevious:    true,
		PreviousScanID: 7,
		New: []history.Change{
			{Key: "cve:CVE-2026-0001:apache2", Kind: history.ChangeNew, Service: "apache2", State: history.State{Severity: "ALTA"}},
			{Key: "cve:CVE-2026-0002:apache2", Kind: history.ChangeNew, Service: "apache2", State: history.State{Severity: "ALTA"}},
			{Key: "cve:CVE-2026-0003:apache2", Kind: history.ChangeNew, Service: "apache2", State: history.State{Severity: "MEDIA"}},
			{Key: "cve:CVE-2026-0004:apache2", Kind: history.ChangeNew, Service: "apache2", State: history.State{Severity: "BAJA"}},
			{Key: "cve:CVE-2026-0005:apache2", Kind: history.ChangeNew, Service: "apache2", State: history.State{Severity: "ALTA"}},
		},
	}
	model = model.clamp()
	footer := renderASCII(strings.Join(model.footerLines(), "\n"))
	if !strings.Contains(footer, "[j/k] desplazar") {
		t.Fatalf("el pie de Cambios no ofrece desplazar:\n%s", footer)
	}
	before := renderASCII(model.render())
	if !strings.Contains(before, "CVE-2026-0001") {
		t.Fatalf("en 80x14 no se ve el primer cambio:\n%s", before)
	}
	if strings.Contains(before, "CVE-2026-0005") {
		t.Fatalf("el test necesita cambios fuera de la ventana inicial:\n%s", before)
	}
	for i := 0; i < 8; i++ {
		model, _ = updateKey(t, model, "j")
	}
	if model.changesOffset == 0 {
		t.Fatal("j no desplazó la lista de cambios")
	}
	after := renderASCII(model.render())
	if !strings.Contains(after, "CVE-2026-0005") {
		t.Fatalf("j no alcanzó el último cambio:\n%s", after)
	}
	model, _ = updateKey(t, model, "home")
	if model.changesOffset != 0 {
		t.Fatalf("home dejó offset=%d", model.changesOffset)
	}
	model, _ = updateKey(t, model, "end")
	if model.changesOffset != model.changesMaxScroll() || model.changesMaxScroll() == 0 {
		t.Fatalf("end dejó offset=%d/%d", model.changesOffset, model.changesMaxScroll())
	}
	model, _ = updateKey(t, model, "pgup")
	if model.changesOffset == model.changesMaxScroll() {
		t.Fatal("pgup no movió el scroll")
	}
}

func TestAgrandarTerminalRellenaListaPrioridad(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 120, 48
	for i := 0; i < 30; i++ {
		model.candidates = append(model.candidates, priority.Candidate{
			Key:      fmt.Sprintf("cve:CVE-2027-%04d:apache2", i),
			Kind:     priority.KindCVE,
			Service:  "apache2",
			Port:     "443/todas",
			CVEID:    fmt.Sprintf("CVE-2027-%04d", i),
			Severity: "ALTA",
			Exposed:  true,
			KEV:      true,
		})
	}
	model.priorityCursor = 0
	model = model.classifyForTest()
	for i := 0; i < len(model.visibleCandidates())-1; i++ {
		model = model.movePriority(1)
	}
	model = model.ensureVisible()
	countRows := func() int {
		n := 0
		for _, line := range strings.Split(renderASCII(model.render()), "\n") {
			if strings.Contains(line, "CVE-2027-") {
				n++
			}
		}
		return n
	}
	before := countRows()
	if before < 10 {
		t.Fatalf("filas visibles iniciales = %d", before)
	}
	resize := func(w, h int) {
		next, _ := model.Update(tea.WindowSizeMsg{Width: w, Height: h})
		model = next.(Model)
	}
	resize(60, 14)
	resize(120, 48)
	after := countRows()
	if after < before-2 || after < 12 {
		t.Fatalf("al agrandar la lista mostró %d filas, antes %d", after, before)
	}
}

func modelStateKey(m Model) string {
	return fmt.Sprintf("%v|%v|%d|%d|%d|%d|%d|%v|%v|%v|%v|%v|%v|%d|%d|%d|%d|%d",
		m.view, m.focus, m.priorityCursor, m.cursor, m.watchlistCursor,
		m.watchlistCVECursor, m.level, m.filtering, m.all, m.loading, m.help,
		m.survey.open, m.popup != nil, m.priorityOffset, m.offset,
		m.detailOffset, m.solutionOffset, m.changesOffset)
}

func TestAtajosSoloEnSuPestana(t *testing.T) {
	base := priorityTestModel()
	for _, view := range []viewMode{viewChanges, viewTechnologies, viewAgents} {
		model := base
		model.view = view
		model.filtering = false
		model.filter = "previo"
		model.all = false
		model.level = priority.LevelAlta

		model, _ = updateKey(t, model, "/")
		if model.filtering || model.filter != "previo" {
			t.Fatalf("%v: / mutó el estado fuera de Inventario", view)
		}
		model, _ = updateKey(t, model, "a")
		if model.all {
			t.Fatalf("%v: a mutó el estado fuera de Inventario", view)
		}
		model, _ = updateKey(t, model, "s")
		if model.level != priority.LevelAlta {
			t.Fatalf("%v: s cambió el nivel de severidad fuera de Prioridad", view)
		}
	}

	inventory := base
	inventory.view = viewInventory
	inventory.filtering = false
	inventory, _ = updateKey(t, inventory, "/")
	if !inventory.filtering {
		t.Fatal("/ no activó el filtro en Inventario")
	}
	inventory, _ = updateKey(t, inventory, "esc")
	inventory, _ = updateKey(t, inventory, "a")
	if !inventory.all {
		t.Fatal("a no alternó a todas en Inventario")
	}
	inventory.level = priority.LevelAlta
	inventory, _ = updateKey(t, inventory, "s")
	if inventory.level != priority.LevelAlta {
		t.Fatal("s cambió el nivel en Inventario")
	}

	models := map[viewMode]Model{
		viewPriority: base,
		viewInventory: func() Model {
			m := testModel()
			m.view = viewInventory
			return m
		}(),
		viewChanges: func() Model {
			m := base
			m.view = viewChanges
			m.width, m.height = 80, 14
			m.diff = &history.Diff{HasPrevious: true}
			for i := 0; i < 30; i++ {
				m.diff.New = append(m.diff.New, history.Change{
					Key:   fmt.Sprintf("cve:CVE-2026-%04d:apache2", i),
					Kind:  history.ChangeNew,
					State: history.State{Severity: "ALTA"},
				})
			}
			return m
		}(),
		viewTechnologies: func() Model {
			m := base
			m.view = viewTechnologies
			m.watchlistItems = []watchlist.LocalItem{
				{ID: 1, Label: "apache2"},
				{ID: 2, Label: "samba"},
			}
			m.watchlistCVEs = []watchapp.CVEMatch{
				{CVE: m.cves[0], Labels: []string{"apache2"}},
			}
			return m
		}(),
		viewAgents: func() Model {
			m := base
			m.view = viewAgents
			return m
		}(),
	}
	for view, model := range models {
		for _, item := range footerItems(view) {
			before := model
			next, cmd := updateKey(t, model, item.action)
			if cmd == nil && modelStateKey(next) == modelStateKey(before) {
				t.Fatalf("%v: el botón visible %q (%s) no produjo cambio", view, item.label, item.action)
			}
		}
	}
}

func TestEnterAbrePopupExposicion(t *testing.T) {
	openExposure := func(model Model) (Model, priority.Candidate) {
		t.Helper()
		index := -1
		var selected priority.Candidate
		for i, candidate := range model.visibleCandidates() {
			if candidate.Kind == exposure.KindTelnet {
				index = i
				selected = candidate
			}
		}
		if index < 0 {
			t.Fatal("sin hallazgo Telnet en Prioridad")
		}
		model.priorityCursor = index
		return model.clampPriority(), selected
	}

	model := priorityTestModel()
	model.width, model.height = 100, 30
	model, selected := openExposure(model)
	model, _ = updateKey(t, model, "enter")
	view := renderASCII(model.render())
	for _, needle := range []string{
		"Tipo: Telnet", "Servicio: host", "23/todas", "Severidad: ALTA",
		"Evidencia: ss: 0.0.0.0:23 (todas)", "Fuente:", "Acción: Actuar", "Triage:",
		"esc cerrar",
	} {
		if !strings.Contains(view, needle) {
			t.Fatalf("popup de exposición sin %q:\n%s", needle, view)
		}
	}
	model, _ = updateKey(t, model, "esc")
	if strings.Contains(renderASCII(model.render()), "esc cerrar") {
		t.Fatal("esc no cerró el popup de exposición")
	}
	after, _ := model.selectedCandidate()
	if after.Key != selected.Key {
		t.Fatalf("esc cambió la selección de %q a %q", selected.Key, after.Key)
	}

	model.width, model.height = 80, 24
	for i := range model.candidates {
		if model.candidates[i].Kind == exposure.KindTelnet {
			model.candidates[i].Evidence = strings.Repeat("evidencia larga ", 80) + "final-marcador"
		}
	}
	model = model.classifyForTest()
	model, _ = openExposure(model)
	model, _ = updateKey(t, model, "enter")
	if strings.Contains(renderASCII(model.render()), "final-marcador") {
		t.Fatal("el popup de exposición debería necesitar scroll")
	}
	for i := 0; i < 8; i++ {
		model, _ = updateKey(t, model, "pgdown")
	}
	if !strings.Contains(renderASCII(model.render()), "final-marcador") {
		t.Fatalf("pgdown no alcanzó el final del popup:\n%s", renderASCII(model.render()))
	}
	model, _ = updateKey(t, model, "esc")

	cveModel := priorityTestModel()
	cveModel.width, cveModel.height = 100, 30
	for i, candidate := range cveModel.visibleCandidates() {
		if candidate.CVEID == "CVE-2026-0002" {
			cveModel.priorityCursor = i
		}
	}
	cveModel = cveModel.clampPriority()
	cveModel, _ = updateKey(t, cveModel, "enter")
	cveView := renderASCII(cveModel.render())
	for _, needle := range []string{"CVE-2026-0002", "Versión corregida: 2.4.67-1", "esc cerrar"} {
		if !strings.Contains(cveView, needle) {
			t.Fatalf("el popup de CVE perdió %q:\n%s", needle, cveView)
		}
	}
}

func clickModel(t *testing.T, model Model, x, y int) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := model.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	typed, ok := next.(Model)
	if !ok {
		t.Fatalf("Update de mouse devolvió %T, quiero Model", next)
	}
	return typed, cmd
}

func TestMousePestanasFilasYPie(t *testing.T) {
	view := priorityTestModel().View()
	if view.MouseMode != tea.MouseModeCellMotion {
		t.Fatalf("MouseMode = %v, quiero MouseModeCellMotion", view.MouseMode)
	}

	model := priorityTestModel()
	model.width, model.height = 100, 30
	tabLine := renderASCII(model.renderTabBar())
	x := strings.Index(tabLine, "Tecnologías") + 2
	model, _ = clickModel(t, model, x, model.headerHeight()-1)
	if model.view != viewTechnologies {
		t.Fatalf("clic en Tecnologías dejó view=%v", model.view)
	}
	tabLine = renderASCII(model.renderTabBar())
	x = strings.Index(tabLine, "Cambios") + 1
	model, _ = clickModel(t, model, x, model.headerHeight()-1)
	if model.view != viewChanges {
		t.Fatalf("clic en Cambios dejó view=%v", model.view)
	}

	model = priorityTestModel()
	model.width, model.height = 100, 30
	bodyStart := model.headerHeight() + model.bannerHeight()
	rows := model.priorityRows()
	targetRow := -1
	targetCandidate := -1
	for i, row := range rows {
		if row.candidate >= 0 && row.candidate != model.priorityCursor {
			targetRow = i
			targetCandidate = row.candidate
		}
	}
	if targetRow < 0 {
		t.Fatal("sin fila visible para seleccionar")
	}
	model.focus = focusDetail
	y := bodyStart + 2 + (targetRow - model.priorityOffset)
	model, _ = clickModel(t, model, 5, y)
	if model.priorityCursor != targetCandidate || model.focus != focusServices {
		t.Fatalf("clic en fila dejó cursor=%d/%d focus=%v", model.priorityCursor, targetCandidate, model.focus)
	}

	stable := model
	for _, point := range [][2]int{{5, bodyStart}, {5, bodyStart + 1}, {0, y}, {50, 0}} {
		next, _ := clickModel(t, model, point[0], point[1])
		if modelStateKey(next) != modelStateKey(stable) {
			t.Fatalf("clic en borde/título/zona vacía cambió estado en %v", point)
		}
	}

	clickFooter := func(model Model, needle string) (Model, tea.Cmd) {
		t.Helper()
		lines := model.footerLines()
		footerStart := model.headerHeight() + model.bannerHeight() + model.bodyHeight()
		for i, line := range lines {
			plain := renderASCII(line)
			if at := strings.Index(plain, needle); at >= 0 {
				return clickModel(t, model, at+1, footerStart+i)
			}
		}
		t.Fatalf("no se encontró %q en el pie %v", needle, lines)
		return model, nil
	}

	model = priorityTestModel()
	model.width, model.height = 100, 30
	model, _ = clickFooter(model, "ayuda")
	if !model.help {
		t.Fatal("clic en ayuda no abrió la ayuda")
	}

	model = priorityTestModel()
	model.width, model.height = 100, 30
	model, _ = clickFooter(model, "abrir")
	if !model.hasPopup() {
		t.Fatal("clic en abrir no abrió el popup")
	}

	model = priorityTestModel()
	model.width, model.height = 100, 30
	beforeLevel := model.level
	model, _ = clickFooter(model, "severidad")
	if model.level == beforeLevel {
		t.Fatal("clic en severidad no rotó el nivel")
	}

	model = priorityTestModel()
	model.width, model.height = 100, 30
	_, cmd := clickFooter(model, "salir")
	if cmd == nil {
		t.Fatal("clic en salir no devolvió comando de salida")
	}

	model = priorityTestModel()
	model.width, model.height = 100, 30
	model.view = viewChanges
	model, _ = clickFooter(model, "volver")
	if model.view != viewPriority {
		t.Fatalf("clic en volver dejó view=%v, quiero Prioridad", model.view)
	}

	model = priorityTestModel()
	model.width, model.height = 100, 30
	before := model.priorityCursor
	model, _ = updateKey(t, model, "j")
	if model.priorityCursor == before {
		t.Fatal("el teclado dejó de funcionar tras habilitar mouse")
	}
}

func TestUpdateNoMutaElModeloOriginal(t *testing.T) {
	original := testModel()
	originalCursor := original.cursor
	originalFocus := original.focus
	originalFilter := original.filter
	originalAll := original.all
	originalCVECursor := original.cveCursor

	modified, _ := updateKey(t, original, "j")
	modified, _ = updateKey(t, modified, "tab")
	modified, _ = updateKey(t, modified, "j")
	modified, _ = updateKey(t, modified, "a")
	modified.filter = "apache"

	if original.cursor != originalCursor {
		t.Fatalf("cursor original mutado: %d", original.cursor)
	}
	if original.focus != originalFocus {
		t.Fatalf("focus original mutado: %v", original.focus)
	}
	if original.filter != originalFilter {
		t.Fatalf("filtro original mutado: %q", original.filter)
	}
	if original.all != originalAll {
		t.Fatalf("toggle original mutado: %v", original.all)
	}
	if original.cveCursor != originalCVECursor {
		t.Fatalf("cursor de CVE original mutado: %d", original.cveCursor)
	}
	if modified.cursor == originalCursor && modified.focus == originalFocus {
		t.Fatal("la transición no cambió nada")
	}
}

func TestNavegacionTabYPopup(t *testing.T) {
	model := testModel()

	model, _ = updateKey(t, model, "j")
	if model.cursor != 1 {
		t.Fatalf("cursor = %d, quiero 1", model.cursor)
	}

	model, _ = updateKey(t, model, "tab")
	if model.focus != focusDetail {
		t.Fatalf("focus = %v, quiero detalle", model.focus)
	}

	model, _ = updateKey(t, model, "j")
	if model.cveCursor != 0 {
		t.Fatalf("cursor de CVE = %d, quiero 0 (samba tiene una CVE)", model.cveCursor)
	}

	model, _ = updateKey(t, model, "enter")
	if model.popup == nil || model.popup.CVEID != "CVE-2024-1234" {
		t.Fatalf("popup = %+v", model.popup)
	}

	model, _ = updateKey(t, model, "esc")
	if model.popup != nil {
		t.Fatal("esc no cerró el popup")
	}
	if model.focus != focusDetail {
		t.Fatal("esc del popup no debe cambiar el foco")
	}

	model, _ = updateKey(t, model, "esc")
	if model.focus != focusServices {
		t.Fatal("esc desde detalle debe volver a servicios")
	}
}

func TestPopupDescripcionCompletaConScroll(t *testing.T) {
	model := testModel()
	model.width, model.height = 80, 24
	model.cves[0].Summary = strings.Repeat("palabra ", 120) + " final-marcador"
	cve := model.cves[0]
	model.popup = &cve
	model.popupScroll = 0

	view := renderASCII(model.render())
	if contains(view, "final-marcador") {
		t.Fatalf("el resumen cabe entero; el test no ejercita el scroll:\n%s", view)
	}
	if !contains(view, "esc cerrar") || !contains(view, "desplazar") {
		t.Fatalf("falta la ayuda de scroll:\n%s", view)
	}

	for i := 0; i < 200; i++ {
		model, _ = updateKey(t, model, "j")
	}
	view = renderASCII(model.render())
	if !contains(view, "final-marcador") {
		t.Fatalf("la descripción completa no es alcanzable:\n%s", view)
	}

	model, _ = updateKey(t, model, "esc")
	if model.popup != nil {
		t.Fatal("esc no cerró el popup")
	}
	if model.popupScroll != 0 {
		t.Fatalf("popupScroll = %d tras cerrar, quiero 0", model.popupScroll)
	}
}

func TestFiltroYToggleTodas(t *testing.T) {
	model := testModel()
	if len(model.visibleServices()) != 3 {
		t.Fatalf("visibles = %d, quiero 3 relevantes", len(model.visibleServices()))
	}

	model, _ = updateKey(t, model, "a")
	if len(model.visibleServices()) != 4 {
		t.Fatalf("visibles con a = %d, quiero 4", len(model.visibleServices()))
	}

	model, _ = updateKey(t, model, "a")
	model, _ = updateKey(t, model, "/")
	for _, r := range "samba" {
		model, _ = updateKey(t, model, string(r))
	}
	if !model.filtering || model.filter != "samba" {
		t.Fatalf("filtro = %q (editando=%v)", model.filter, model.filtering)
	}

	model, _ = updateKey(t, model, "enter")
	services := model.visibleServices()
	if len(services) != 1 || services[0].Name != "smbd" {
		t.Fatalf("filtro por producto: %+v", services)
	}

	model, _ = updateKey(t, model, "esc")
	if model.filter != "" || len(model.visibleServices()) != 3 {
		t.Fatalf("esc no limpió el filtro: %q", model.filter)
	}
}

func TestFiltroEscRestauraElAnterior(t *testing.T) {
	model := testModel()
	model.filter = "apa"
	model, _ = updateKey(t, model, "/")
	model, _ = updateKey(t, model, "x")
	if model.filter != "apax" {
		t.Fatalf("filtro en edición = %q", model.filter)
	}
	model, _ = updateKey(t, model, "esc")
	if model.filter != "apa" {
		t.Fatalf("esc debe restaurar %q, quedó %q", "apa", model.filter)
	}
}

func TestFiltroSinResultadosYTeclasDeSalida(t *testing.T) {
	model := testModel()
	model.filter = "no-existe"
	model = model.clamp()
	if len(model.visibleServices()) != 0 {
		t.Fatal("esperaba cero resultados")
	}
	if !contains(model.render(), "sin resultados") {
		t.Fatalf("la vista no avisa el filtro vacío:\n%s", model.render())
	}

	_, cmd := updateKey(t, model, "q")
	if cmd == nil {
		t.Fatal("q no devolvió comando de salida")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("q devolvió %T, quiero tea.QuitMsg", cmd())
	}

	_, cmd = updateKey(t, model, "ctrl+c")
	if cmd == nil {
		t.Fatal("ctrl+c no devolvió comando de salida")
	}
}

func TestRecargarActivaLoadingYDevuelveComando(t *testing.T) {
	model := testModel()
	model, cmd := updateKey(t, model, "r")
	if cmd == nil {
		t.Fatal("r no devolvió comando")
	}
	if !model.loading {
		t.Fatal("r debe activar el estado de carga")
	}
	if model.err != nil {
		t.Fatalf("r limpió el error, quedó %v", model.err)
	}
}

func TestRecargarConservaSeleccionPrioridad(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 100, 30
	model, _ = updateKey(t, model, "j")
	before, ok := model.selectedCandidate()
	if !ok || model.priorityCursor == 0 {
		t.Fatalf("el test necesita una fila distinta de la primera: cursor=%d", model.priorityCursor)
	}

	model, _ = updateKey(t, model, "r")
	next, _ := model.Update(inventoryMsg{bundle: testBundle()})
	reloaded := next.(Model)
	after, ok := reloaded.selectedCandidate()
	if !ok || after.Key != before.Key {
		t.Fatalf("r cambió la selección de %q a %q", before.Key, after.Key)
	}
	if reloaded.priorityCursor != model.priorityCursor {
		t.Fatalf("r cambió cursor de %d a %d", model.priorityCursor, reloaded.priorityCursor)
	}
}

func TestRecargarConservaSeleccionInventario(t *testing.T) {
	model := testModel()
	model.view = viewInventory
	model.cursor = 1
	beforeService, ok := model.selectedService()
	if !ok || beforeService.Name != "smbd" {
		t.Fatalf("servicio inicial = %+v, quiero smbd", beforeService)
	}

	model, _ = updateKey(t, model, "r")
	next, _ := model.Update(inventoryMsg{bundle: testBundle()})
	reloaded := next.(Model)
	afterService, ok := reloaded.selectedService()
	if !ok || afterService.Name != beforeService.Name || reloaded.cursor != 1 {
		t.Fatalf("r cambió servicio de %q a %q (cursor=%d)",
			beforeService.Name, afterService.Name, reloaded.cursor)
	}

	model = testModel()
	model.view = viewInventory
	model.cursor = 0
	model.cveCursor = 1
	beforeCVE, ok := model.selectedCVE()
	if !ok || beforeCVE.CVEID != "CVE-2025-0001" {
		t.Fatalf("CVE inicial = %+v", beforeCVE)
	}
	model, _ = updateKey(t, model, "r")
	next, _ = model.Update(inventoryMsg{bundle: testBundle()})
	reloaded = next.(Model)
	next, _ = reloaded.Update(cvesMsg{cves: testModel().cves})
	reloaded = next.(Model)
	afterCVE, ok := reloaded.selectedCVE()
	if !ok || afterCVE.CVEID != beforeCVE.CVEID || reloaded.cveCursor != 1 {
		t.Fatalf("r cambió CVE de %q a %q (cursor=%d)",
			beforeCVE.CVEID, afterCVE.CVEID, reloaded.cveCursor)
	}
}

func TestMensajesDeCarga(t *testing.T) {
	model := NewModel(context.Background(), Options{Hostname: "demo-host"})
	model.width, model.height = 100, 30

	next, cmd := model.Update(inventoryMsg{bundle: testBundle()})
	loaded := next.(Model)
	if loaded.loading {
		t.Fatal("inventoryMsg debe apagar loading")
	}
	if loaded.totals.Reviewed != 467 {
		t.Fatalf("totales = %+v", loaded.totals)
	}
	if cmd != nil {
		t.Fatal("sin catálogo no debe pedir CVEs")
	}

	next, _ = loaded.Update(cvesMsg{cves: testModel().cves})
	loaded = next.(Model)
	if len(loaded.cves) != 3 {
		t.Fatalf("CVEs = %d", len(loaded.cves))
	}

	next, _ = loaded.Update(errMsg{err: context.Canceled})
	loaded = next.(Model)
	if loaded.err == nil || loaded.loading {
		t.Fatalf("errMsg = %v, loading=%v", loaded.err, loaded.loading)
	}
}

func TestEnterDesdeServiciosAbreLaPrimeraCVE(t *testing.T) {
	model := testModel()
	model, _ = updateKey(t, model, "enter")
	if model.popup == nil {
		t.Fatal("enter desde servicios no abrió popup")
	}
	if model.popup.CVEID != "CVE-2026-0002" {
		t.Fatalf("CVE abierta = %q", model.popup.CVEID)
	}
}

func contains(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}
