package handlers

import (
	"net/url"
	"sort"
	"time"

	"github.com/fabian/skad/internal/ingest"
)

type panelActividadView struct {
	Tipo      string
	Host      string
	HostURL   string
	Fecha     string
	Servicios int
	Mapeados  int
	Clave     string
	Estados   string
	Nota      string
}

func (h *PanelHandler) construirActividadView(items []ingest.Actividad, ahora time.Time) []panelActividadView {
	ordenados := append([]ingest.Actividad(nil), items...)
	sort.SliceStable(ordenados, func(i, j int) bool {
		return ordenados[i].Fecha.After(ordenados[j].Fecha)
	})
	total := len(ordenados)
	if total > limiteActividadReciente {
		total = limiteActividadReciente
	}
	vistas := make([]panelActividadView, 0, total)
	for _, item := range ordenados[:total] {
		vista := panelActividadView{
			Tipo:    item.Tipo,
			Host:    item.Host,
			HostURL: "/maquinas/" + url.PathEscape(item.Host),
			Fecha:   edadRelativa(ahora.Sub(item.Fecha), h.Timezone),
		}
		if item.Tipo == ingest.ActividadScan {
			vista.Servicios = item.Servicios
			vista.Mapeados = item.Mapeados
		} else {
			vista.Clave = item.Clave
			vista.Nota = item.Nota
			anterior := item.EstadoAnterior
			if anterior == "" {
				anterior = "—"
			}
			vista.Estados = anterior + " → " + item.EstadoNuevo
		}
		vistas = append(vistas, vista)
	}
	return vistas
}
