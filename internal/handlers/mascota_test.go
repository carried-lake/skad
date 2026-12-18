package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMascotaCSSServidaConAnimaciones(t *testing.T) {
	panel := &PanelHandler{}
	rec := httptest.NewRecorder()
	panel.MascotaCSS(rec, httptest.NewRequest(http.MethodGet, "/static/mascota.css", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "text/css") {
		t.Fatalf("Content-Type = %q", got)
	}
	css := rec.Body.String()
	for _, texto := range []string{
		"--mascota-cyan", ".mascota__eye", ".resumen-ping", ".login-mascot",
		".sync-mascot", ".mascota:hover .mascota__svg", ".mascota--loading",
		".mascota--success", ".mascota--error", "@keyframes mascota-float",
		"@keyframes mascota-blink", "@keyframes mascota-hover",
		"@keyframes mascota-loading", "@keyframes mascota-success",
		"@keyframes mascota-error", "prefers-reduced-motion",
	} {
		if !strings.Contains(css, texto) {
			t.Fatalf("la hoja de la mascota no contiene %q", texto)
		}
	}
}

func TestMascotaResumenPriorizaSyncEnCurso(t *testing.T) {
	vista := panelHomeView{
		SyncEnCurso: true,
		Total:       1,
		Criticas:    1,
	}
	got := mascotaResumen(vista)
	if got.Estado != MascotaLoading || got.Etiqueta != "Ping sincronizando" ||
		got.Clase != "resumen-ping" {
		t.Fatalf("mascota en sync = %+v", got)
	}
}

func TestMascotaLoginUsaEstadoIdle(t *testing.T) {
	got := mascotaLogin()
	if got.Estado != MascotaIdle || got.Etiqueta != "Ping" || got.Clase != "login-mascot" {
		t.Fatalf("mascota de login = %+v", got)
	}
}
