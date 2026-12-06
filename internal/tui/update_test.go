package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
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
	m = m.classify()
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
	model = model.classify()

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
