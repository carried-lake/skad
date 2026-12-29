package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvecontext"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/voz"
)

func TestEscaneoFuentesConservaFechaYEstados(t *testing.T) {
	bundle := testBundle()
	scanned := time.Date(2026, 12, 24, 10, 30, 0, 0, time.UTC)
	bundle.ScannedAt = scanned
	bundle.Sources = []store.Source{
		{Name: store.CacheKEV, UpdatedAt: scanned, State: "respaldo"},
		{Name: store.CacheEPSS, UpdatedAt: scanned, State: "vigente"},
		{Name: store.CacheCSIRT, UpdatedAt: scanned, State: "caida"},
	}
	model := NewModel(context.Background(), Options{Hostname: "demo-host"})
	model = model.withInventory(bundle)

	if !model.scannedAt.Equal(scanned) {
		t.Fatalf("scannedAt = %v, quiero %v", model.scannedAt, scanned)
	}
	if len(model.sources) != 3 {
		t.Fatalf("fuentes = %+v", model.sources)
	}
	if model.sources[0].State != "respaldo" || model.sources[1].State != "vigente" || model.sources[2].State != "caida" {
		t.Fatalf("estados = %+v", model.sources)
	}
}

func selectCandidateByCVE(t *testing.T, model Model, cveID string) Model {
	t.Helper()
	for i, candidate := range model.visibleCandidates() {
		if candidate.CVEID == cveID {
			model.priorityCursor = i
			return model.clampPriority()
		}
	}
	t.Fatalf("no está el candidato %s en %+v", cveID, model.visibleCandidates())
	return model
}

func lineaVoz(content, needle string) string {
	for _, linea := range strings.Split(content, "\n") {
		if strings.Contains(linea, needle) {
			return linea
		}
	}
	return ""
}

func exigirLineaVoz(t *testing.T, content, needle string, partes ...string) {
	t.Helper()
	linea := lineaVoz(content, needle)
	if linea == "" {
		t.Fatalf("falta la línea %q:\n%s", needle, content)
	}
	for _, parte := range partes {
		if !strings.Contains(linea, parte) {
			t.Fatalf("la línea %q no contiene %q:\n%s", needle, parte, content)
		}
	}
}

func vozTestModel(t *testing.T) Model {
	t.Helper()
	model := contextTestModel(&fakeContextLoader{})
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	model.scannedAt = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	model.sources = []store.Source{
		{Name: store.CacheKEV, UpdatedAt: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), State: "vigente"},
		{Name: store.CacheEPSS, UpdatedAt: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), State: "vigente"},
		{Name: store.CacheCSIRT, UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), State: "vigente"},
	}
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn:  cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "Titular", Points: 10, Comments: 2, Date: "2026-12-02"}}, UpdatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Status: "vigente"},
			nvd: cvecontext.NVDResult{References: []cvecontext.Reference{{URL: "https://vendor.example/a", Source: "vendor@example.com", Tags: []string{"Vendor Advisory"}}}, UpdatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Status: "vigente", VendorAdvisory: true, VendorAdvisoryKnown: true, VendorAdvisoryURL: "https://vendor.example/a"},
		},
	}
	return model
}

func TestVozEvidenciaSeleccion(t *testing.T) {
	model := vozTestModel(t)
	ev, ok := model.evidenciaSeleccion()
	if !ok {
		t.Fatal("no armó evidencia para un CVE seleccionado")
	}
	if ev.CVEID != "CVE-2026-0002" || ev.Producto != "apache2" || ev.Severidad != "ALTA" {
		t.Fatalf("identidad = %+v", ev)
	}
	if ev.FechaEscaneo != "2026-12-24" {
		t.Fatalf("fecha escaneo = %q", ev.FechaEscaneo)
	}
	if ev.Escucha != "todas" || !ev.Afecta || ev.FixedVersion != "2.4.67-1" {
		t.Fatalf("evidencia local = %+v", ev)
	}
	if ev.KEVFuente != voz.Vigente || !ev.KEV || ev.KEVFechaAlta != "" {
		t.Fatalf("evidencia KEV = %+v", ev)
	}
	if ev.EPSSFuente != voz.Vigente || ev.CSIRTFuente != voz.Vigente {
		t.Fatalf("estados = %+v", ev)
	}
	if ev.HNFuente != voz.Vigente || ev.HNMenciones != 1 || ev.NVDFuente != voz.Vigente || !ev.Proveedor || ev.ProveedorURL != "https://vendor.example/a" {
		t.Fatalf("evidencia externa = %+v", ev)
	}

	interp, ok := model.interpretacionSeleccion()
	if !ok {
		t.Fatal("no interpretó la selección")
	}
	if interp.CVE != "CVE-2026-0002" || len(interp.Afirmaciones) == 0 {
		t.Fatalf("interpretación = %+v", interp)
	}
}

func TestVozEvidenciaCargaPendiente(t *testing.T) {
	model := vozTestModel(t)
	model.contexts["CVE-2026-0002"] = contextState{hnLoading: true, nvdLoading: true}
	ev, ok := model.evidenciaSeleccion()
	if !ok {
		t.Fatal("falta evidencia")
	}
	if ev.HNFuente != voz.Cargando || ev.NVDFuente != voz.Cargando {
		t.Fatalf("carga pendiente = HN %q NVD %q", ev.HNFuente, ev.NVDFuente)
	}
	view := renderASCII(model.render())
	if strings.Contains(view, "Mencionado en HN: no") || strings.Contains(view, "Referencia del proveedor: no") {
		t.Fatalf("fuente cargando se dibujó como no:\n%s", view)
	}
	if !strings.Contains(view, "consultando") {
		t.Fatalf("falta estado de carga:\n%s", view)
	}
}

func TestVozEvidenciaFuenteCaidaYRespaldo(t *testing.T) {
	model := vozTestModel(t)
	model.sources = []store.Source{
		{Name: store.CacheKEV, State: "respaldo"},
		{Name: store.CacheEPSS, State: "caida"},
	}
	model.contexts["CVE-2026-0002"] = contextState{
		hnErr: errors.New("sin red"),
		nvd:   cvecontext.NVDResult{Status: "respaldo", UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	}
	ev, ok := model.evidenciaSeleccion()
	if !ok {
		t.Fatal("falta evidencia")
	}
	if ev.KEVFuente != voz.Respaldo || ev.EPSSFuente != voz.Caida || ev.HNFuente != voz.Caida || ev.NVDFuente != voz.Respaldo {
		t.Fatalf("estados = KEV %q EPSS %q HN %q NVD %q", ev.KEVFuente, ev.EPSSFuente, ev.HNFuente, ev.NVDFuente)
	}
}

func TestVozEvidenciaHallazgoSinCVE(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	for i, candidate := range model.visibleCandidates() {
		if candidate.CVEID == "" {
			model.priorityCursor = i
			break
		}
	}
	model = model.clampPriority()
	if _, ok := model.evidenciaSeleccion(); ok {
		t.Fatal("un hallazgo sin CVE no debe armar evidencia de voz")
	}
	if _, ok := model.interpretacionSeleccion(); ok {
		t.Fatal("un hallazgo sin CVE no debe interpretar voz")
	}
}

func TestVozRenderEstados(t *testing.T) {
	model := vozTestModel(t)
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	// Sin versión corregida y sin EPSS: ambos deben ser sin datos, nunca no.
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].FixedVersion = ""
			model.candidates[i].EPSS = nil
			model.candidates[i].KEV = true
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn:  cvecontext.HNResult{Status: "vigente", UpdatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
			nvd: cvecontext.NVDResult{Status: "vigente", VendorAdvisoryKnown: true, UpdatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
		},
	}
	content := renderASCII(strings.Join(model.contextLines(120), "\n"))
	exigirLineaVoz(t, content, "Expuesto en este host", "▲", "SÍ (todas)", "local")
	exigirLineaVoz(t, content, "Actualización disponible", "?", "sin datos", "hecho")
	exigirLineaVoz(t, content, "En KEV", "▲", "SÍ", "oficial")
	exigirLineaVoz(t, content, "EPSS", "?", "sin datos", "señal")
	exigirLineaVoz(t, content, "Referencia del proveedor", "○", "no", "oficial")
	exigirLineaVoz(t, content, "Mencionado en HN", "○", "no", "comunidad")
	if !strings.Contains(content, "sin menciones") {
		t.Fatalf("voz sin menciones:\n%s", content)
	}
	if strings.Contains(content, "seguro") || strings.Contains(content, "sin riesgo") {
		t.Fatalf("la voz implicó seguridad:\n%s", content)
	}
}

func TestVozColoresDeLaGuia(t *testing.T) {
	model := vozTestModel(t)
	score := 0.1368
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].EPSS = &score
			model.candidates[i].Alerts = []catalog.Alert{{
				Country: "CL", Code: "AVC26-00739", Title: "Aviso oficial",
				URL: "https://csirt.gob.cl/alertas/avc26-00739/", Date: "2026-10-13",
			}}
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderTrueColor(strings.Join(model.contextLines(160), "\n"))
	for name, codigo := range map[string]string{
		"riesgo":    "247;118;142",
		"a favor":   "158;206;106",
		"señal":     "224;175;104",
		"comunidad": "187;154;247",
		"oficial":   "122;162;247",
		"local":     "125;207;255",
		"muted":     "139;147;184",
		"enlace":    "143;176;255",
	} {
		if !strings.Contains(content, codigo) {
			t.Errorf("falta el color %s (%s) en Noticias", name, codigo)
		}
	}
}

func TestVozColumnasYSellosDeLaGuia(t *testing.T) {
	model := vozTestModel(t)
	score := 0.1368
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].EPSS = &score
			model.candidates[i].Alerts = []catalog.Alert{{
				Country: "CL", Code: "AVC26-00739", Title: "Aviso oficial",
				URL: "https://csirt.gob.cl/alertas/avc26-00739/", Date: "2026-10-13",
			}}
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderASCII(strings.Join(model.contextLines(160), "\n"))
	exigirLineaVoz(t, content, "Expuesto en este host", "▲", "SÍ (todas)", "local")
	exigirLineaVoz(t, content, "Actualización disponible", "✔", "SÍ", "hecho")
	exigirLineaVoz(t, content, "En KEV", "▲", "SÍ", "oficial")
	exigirLineaVoz(t, content, "Alerta CSIRT", "▲", "SÍ", "oficial")
	exigirLineaVoz(t, content, "Referencia del proveedor", "●", "SÍ", "oficial")
	exigirLineaVoz(t, content, "EPSS", "◆", "13.68%", "señal")
	exigirLineaVoz(t, content, "Mencionado en HN", "●", "SÍ (1)", "comunidad")
	if !strings.Contains(content, "Voz del CVE") || !strings.Contains(content, "NVD · referencias") || !strings.Contains(content, "Hacker News") {
		t.Fatalf("faltan encabezados de la guía:\n%s", content)
	}
}

func TestVozReferenciaExploitEnRojo(t *testing.T) {
	model := vozTestModel(t)
	model.contexts["CVE-2026-0002"] = contextState{
		nvd: cvecontext.NVDResult{
			References: []cvecontext.Reference{{
				URL: "https://github.com/example/poc", Source: "CVE Program",
				Tags: []string{"Exploit", "Third Party Advisory"},
			}},
			Status: "vigente", VendorAdvisoryKnown: true,
		},
	}
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	plain := renderASCII(strings.Join(model.contextLines(160), "\n"))
	if !strings.Contains(plain, "▲ Exploit, Third Party Advisory") {
		t.Fatalf("la referencia exploit no se marca:\n%s", plain)
	}
	colored := renderTrueColor(strings.Join(model.contextLines(160), "\n"))
	if !strings.Contains(colored, "247;118;142") {
		t.Fatalf("la referencia exploit no usa color de riesgo:\n%q", colored)
	}
	if !strings.Contains(colored, "143;176;255") {
		t.Fatalf("el enlace NVD no usa color de enlace:\n%q", colored)
	}
}

func TestVozDatoAntiguoYFuenteNoDisponible(t *testing.T) {
	model := vozTestModel(t)
	model.sources = []store.Source{
		{Name: store.CacheKEV, UpdatedAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), State: "respaldo"},
		{Name: store.CacheEPSS, State: "caida"},
	}
	model.contexts["CVE-2026-0002"] = contextState{
		hn:  cvecontext.HNResult{Status: "respaldo", UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		nvd: cvecontext.NVDResult{Status: "respaldo", UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	}
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderASCII(strings.Join(model.contextLines(120), "\n"))
	exigirLineaVoz(t, content, "En KEV", "!", "dato antiguo", "oficial", "2026-12-20")
	exigirLineaVoz(t, content, "EPSS", "?", "sin datos", "señal")
	exigirLineaVoz(t, content, "Mencionado en HN", "!", "dato antiguo", "comunidad")

	caido := vozTestModel(t)
	caido.contexts["CVE-2026-0002"] = contextState{
		hnErr: errors.New("sin red"), nvdErr: errors.New("sin red"),
	}
	caido = selectCandidateByCVE(t, caido, "CVE-2026-0002")
	content = renderASCII(strings.Join(caido.contextLines(120), "\n"))
	exigirLineaVoz(t, content, "En KEV", "▲", "SÍ", "oficial")
	exigirLineaVoz(t, content, "Mencionado en HN", "?", "sin datos", "comunidad")
	exigirLineaVoz(t, content, "Referencia del proveedor", "?", "sin datos", "oficial")
	if !strings.Contains(content, "no disponible") {
		t.Fatalf("fuente caída sin aviso:\n%s", content)
	}
}

func TestVozAlertaCSIRTOficial(t *testing.T) {
	model := vozTestModel(t)
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].Alerts = []catalog.Alert{{
				Country: "CL", Code: "AVC26-00739", Title: "Aviso oficial",
				URL: "https://csirt.gob.cl/alertas/avc26-00739/", Date: "2026-10-13",
			}}
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderASCII(strings.Join(model.contextLines(160), "\n"))
	exigirLineaVoz(t, content, "Alerta CSIRT", "▲", "SÍ", "oficial")
	for _, needle := range []string{
		"AVC26-00739", "Aviso oficial", "https://csirt.gob.cl/alertas/avc26-00739/",
	} {
		if !strings.Contains(content, needle) {
			t.Fatalf("alerta CSIRT sin %q:\n%s", needle, content)
		}
	}
	if strings.Contains(content, "explotación confirmada") {
		t.Fatalf("la voz presentó el CSIRT como explotación:\n%s", content)
	}
}

func TestVozPopupNoticiasMismaComposicion(t *testing.T) {
	model := vozTestModel(t)
	model.width, model.height = 140, 50
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	full := renderASCII(strings.Join(model.contextLines(120), "\n"))

	model.popupPanel = popupPanelContext
	popup := renderASCII(model.render())
	for _, needle := range []string{"Noticias", "Voz del CVE", "NVD", "Hacker News", "Titular", "https://vendor.example/a"} {
		if !strings.Contains(popup, needle) {
			t.Fatalf("popup Noticias sin %q:\n%s", needle, popup)
		}
	}
	if !strings.Contains(full, "Voz del CVE") || !strings.Contains(full, "Hacker News") {
		t.Fatalf("composición del panel incompleta:\n%s", full)
	}
}

func TestVozProductoSoloLoopback(t *testing.T) {
	model := vozTestModel(t)
	for i := range model.services {
		if model.services[i].Product == "apache2" {
			model.services[i].Listening = []discovery.ListeningPort{{Port: 443, Scope: discovery.ScopeLoopback}}
		}
	}
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].Exposed = false
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	ev, ok := model.evidenciaSeleccion()
	if !ok || ev.Escucha != "loopback" {
		t.Fatalf("escucha = %q, quiero loopback", ev.Escucha)
	}
	content := renderASCII(strings.Join(model.contextLines(120), "\n"))
	exigirLineaVoz(t, content, "Expuesto en este host", "○", "no", "local")
}

func TestVozKEVFueraYEPSSConPuntaje(t *testing.T) {
	model := vozTestModel(t)
	score := 0.42
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].KEV = false
			model.candidates[i].KEVDateAdded = ""
			model.candidates[i].EPSS = &score
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderASCII(strings.Join(model.contextLines(120), "\n"))
	exigirLineaVoz(t, content, "En KEV", "○", "no", "oficial")
	exigirLineaVoz(t, content, "EPSS", "◆", "42.00%", "señal")

	model = vozTestModel(t)
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].KEVDateAdded = "2025-05-01"
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content = renderASCII(strings.Join(model.contextLines(120), "\n"))
	exigirLineaVoz(t, content, "En KEV", "▲", "SÍ", "oficial")
	if !strings.Contains(content, "2025-05-01") {
		t.Fatalf("KEV sin fecha de alta:\n%s", content)
	}
}

func TestVozOrdenYDentroDelPanel(t *testing.T) {
	model := vozTestModel(t)
	score := 0.1
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].EPSS = &score
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderASCII(strings.Join(model.contextLines(160), "\n"))
	orden := []string{"Expuesto en este host", "Actualización disponible", "En KEV", "EPSS", "NVD", "Hacker News"}
	prev := -1
	for _, needle := range orden {
		idx := strings.Index(content, needle)
		if idx < 0 {
			t.Fatalf("falta %q:\n%s", needle, content)
		}
		if idx < prev {
			t.Fatalf("orden incorrecto: %q antes de tiempo:\n%s", needle, content)
		}
		prev = idx
	}
}

func TestVozSoloComunidadNoAfirmaExplotacion(t *testing.T) {
	model := vozTestModel(t)
	model.sources = nil
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].KEV = false
			model.candidates[i].Alerts = nil
			model.candidates[i].EPSS = nil
		}
	}
	model = model.classifyForTest()
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderASCII(strings.Join(model.contextLines(160), "\n"))
	if strings.Contains(content, "explotación activa") || strings.Contains(content, "explotación confirmada") {
		t.Fatalf("solo comunidad no debe afirmar explotación:\n%s", content)
	}
	exigirLineaVoz(t, content, "Mencionado en HN", "●", "SÍ", "comunidad")
}

func TestVozAusenciaExplicitaSinMensajeDeSeguridad(t *testing.T) {
	model := vozTestModel(t)
	model.contexts["CVE-2026-0002"] = contextState{
		hn:     cvecontext.HNResult{Status: "vigente", UpdatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
		nvdErr: errors.New("sin red"),
	}
	model = selectCandidateByCVE(t, model, "CVE-2026-0002")
	content := renderASCII(strings.Join(model.contextLines(160), "\n"))
	exigirLineaVoz(t, content, "Mencionado en HN", "○", "no", "comunidad")
	exigirLineaVoz(t, content, "Referencia del proveedor", "?", "sin datos", "oficial")
	if !strings.Contains(content, "sin menciones") {
		t.Fatalf("ausencia explícita sin menciones:\n%s", content)
	}
	for _, forbidden := range []string{"seguro", "sin riesgo", "no está siendo explotado"} {
		if strings.Contains(content, forbidden) {
			t.Fatalf("la ausencia no debe implicar %q:\n%s", forbidden, content)
		}
	}

	vacio := vozTestModel(t)
	vacio.sources = nil
	for i := range vacio.candidates {
		if vacio.candidates[i].CVEID == "CVE-2026-0002" {
			vacio.candidates[i].KEV = false
		}
	}
	vacio = vacio.classifyForTest()
	vacio = selectCandidateByCVE(t, vacio, "CVE-2026-0002")
	content = renderASCII(strings.Join(vacio.contextLines(160), "\n"))
	exigirLineaVoz(t, content, "En KEV", "?", "sin datos", "oficial")
}
