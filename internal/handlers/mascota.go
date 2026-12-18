package handlers

import (
	_ "embed"
	"net/http"
)

//go:embed static/mascota.css
var mascotaCSS []byte

type MascotaEstado string

const (
	MascotaIdle    MascotaEstado = "idle"
	MascotaLoading MascotaEstado = "loading"
	MascotaSuccess MascotaEstado = "success"
	MascotaError   MascotaEstado = "error"
)

type MascotaView struct {
	Estado   MascotaEstado
	Etiqueta string
	Clase    string
}

func mascotaResumen(vista panelHomeView) MascotaView {
	switch {
	case vista.TotalesError:
		return MascotaView{}
	case vista.SyncEnCurso:
		return MascotaView{Estado: MascotaLoading, Etiqueta: "Ping sincronizando", Clase: "resumen-ping"}
	case vista.Total > 0 && (vista.Criticas > 0 || vista.Altas > 0):
		return MascotaView{Estado: MascotaError, Etiqueta: "Ping en alerta", Clase: "resumen-ping"}
	case vista.Total > 0:
		return MascotaView{Estado: MascotaIdle, Etiqueta: "Ping tranquilo", Clase: "resumen-ping"}
	case vista.SinCruce:
		return MascotaView{Estado: MascotaIdle, Etiqueta: "Ping sin datos suficientes", Clase: "resumen-ping"}
	default:
		return MascotaView{Estado: MascotaSuccess, Etiqueta: "Ping al día", Clase: "resumen-ping"}
	}
}

func mascotaLogin() MascotaView {
	return MascotaView{Estado: MascotaIdle, Etiqueta: "Ping", Clase: "login-mascot"}
}

func mascotaSync() MascotaView {
	return MascotaView{Estado: MascotaLoading, Etiqueta: "Ping sincronizando", Clase: "sync-mascot"}
}

func (h *PanelHandler) MascotaCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(mascotaCSS)
}
