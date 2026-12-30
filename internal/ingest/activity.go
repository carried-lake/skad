package ingest

import "time"

const (
	ActividadScan   = "scan"
	ActividadTriaje = "triaje"
)

// Actividad es una entrada del bloque «Actividad reciente» del panel.
type Actividad struct {
	Tipo           string
	Host           string
	Fecha          time.Time
	Servicios      int
	Mapeados       int
	Clave          string
	EstadoAnterior string
	EstadoNuevo    string
	Nota           string
}
