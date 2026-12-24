// Package voz traduce evidencia verificable en afirmaciones deterministas y
// honestas sobre un CVE.
package voz

import (
	"sort"
	"strconv"
	"strings"
)

// Clave identifica una afirmación de la voz determinista.
type Clave string

const (
	ClaveExpuesto            Clave = "expuesto"
	ClaveActualizacion       Clave = "actualizacion"
	ClaveKEV                 Clave = "kev"
	ClaveAlertaCSIRT         Clave = "alerta_csirt"
	ClaveReferenciaProveedor Clave = "referencia_proveedor"
	ClaveEPSS                Clave = "epss"
	ClaveMencionHN           Clave = "mencion_hn"
)

// Tipo clasifica la afirmación según el origen de la evidencia.
type Tipo string

const (
	HechoLocal Tipo = "hecho_local"
	Hecho      Tipo = "hecho"
	Oficial    Tipo = "oficial"
	Senal      Tipo = "senal"
	Comunidad  Tipo = "comunidad"
)

// Estado expresa lo que la evidencia permite afirmar.
type Estado string

const (
	Si          Estado = "si"
	No          Estado = "no"
	SinDatos    Estado = "sin_datos"
	DatoAntiguo Estado = "dato_antiguo"
)

// EstadoFuente describe la frescura estructurada de una fuente.
type EstadoFuente string

const (
	Vigente  EstadoFuente = "vigente"
	Respaldo EstadoFuente = "respaldo"
	Caida    EstadoFuente = "caida"
	Cargando EstadoFuente = "cargando"
)

// Fuente identifica de dónde sale una afirmación y su fecha original.
type Fuente struct {
	Nombre string `json:"nombre"`
	Fecha  string `json:"fecha,omitempty"`
}

// AlertaCSIRT es la alerta oficial que menciona un CVE.
type AlertaCSIRT struct {
	Code  string
	Title string
	Date  string
	URL   string
}

// Afirmacion es una afirmación verificable sobre un CVE.
type Afirmacion struct {
	Clave  Clave  `json:"clave"`
	Tipo   Tipo   `json:"tipo"`
	Estado Estado `json:"estado"`
	Fuente Fuente `json:"fuente"`
	Valor  string `json:"valor,omitempty"`
}

// Interpretacion es la voz completa de un CVE.
type Interpretacion struct {
	CVE          string       `json:"cve_id"`
	Severidad    string       `json:"severidad"`
	Producto     string       `json:"producto"`
	Afirmaciones []Afirmacion `json:"afirmaciones"`
}

// Evidencia reúne los hechos de entrada que cada adaptador ya obtuvo.
type Evidencia struct {
	CVEID        string
	Severidad    string
	Producto     string
	FechaEscaneo string

	Escucha             string
	ExpuestoFuente      EstadoFuente
	ExpuestoFecha       string
	Afecta              bool
	FixedVersion        string
	ActualizacionFuente EstadoFuente
	ActualizacionFecha  string

	KEVFuente    EstadoFuente
	KEV          bool
	KEVFechaAlta string
	KEVFecha     string

	CSIRTFuente EstadoFuente
	CSIRT       *AlertaCSIRT
	CSIRTFecha  string

	EPSSFuente EstadoFuente
	EPSS       *float64
	EPSSFecha  string

	NVDFuente         EstadoFuente
	ProveedorConocido bool
	Proveedor         bool
	ProveedorURL      string
	NVDFecha          string

	HNFuente    EstadoFuente
	HNMenciones int
	HNFecha     string

	// TextoAdvertencia se ignora: el estado nunca se deduce de texto libre.
	TextoAdvertencia string

	// Claves limita las afirmaciones emitidas; vacío emite todas.
	Claves []Clave
}

var keyOrder = map[Clave]int{
	ClaveExpuesto:            0,
	ClaveActualizacion:       1,
	ClaveKEV:                 2,
	ClaveAlertaCSIRT:         3,
	ClaveReferenciaProveedor: 4,
	ClaveEPSS:                5,
	ClaveMencionHN:           6,
}

var typeOrder = map[Tipo]int{
	HechoLocal: 0,
	Hecho:      1,
	Oficial:    2,
	Senal:      3,
	Comunidad:  4,
}

// Interpretar convierte la evidencia en afirmaciones ordenadas y honestas.
func Interpretar(e Evidencia) Interpretacion {
	incluidas := clavesIncluidas(e.Claves)
	out := Interpretacion{
		CVE:          e.CVEID,
		Severidad:    e.Severidad,
		Producto:     e.Producto,
		Afirmaciones: []Afirmacion{},
	}

	add := func(a Afirmacion) { out.Afirmaciones = append(out.Afirmaciones, a) }

	if incluidas[ClaveExpuesto] {
		add(interpretarExpuesto(e))
	}
	if incluidas[ClaveActualizacion] {
		add(interpretarActualizacion(e))
	}
	if incluidas[ClaveKEV] {
		if a, ok := interpretarKEV(e); ok {
			add(a)
		}
	}
	if incluidas[ClaveAlertaCSIRT] {
		if a, ok := interpretarCSIRT(e); ok {
			add(a)
		}
	}
	if incluidas[ClaveReferenciaProveedor] {
		if a, ok := interpretarReferencia(e); ok {
			add(a)
		}
	}
	if incluidas[ClaveEPSS] {
		if a, ok := interpretarEPSS(e); ok {
			add(a)
		}
	}
	if incluidas[ClaveMencionHN] {
		if a, ok := interpretarHN(e); ok {
			add(a)
		}
	}

	sort.SliceStable(out.Afirmaciones, func(i, j int) bool {
		left, right := out.Afirmaciones[i], out.Afirmaciones[j]
		if typeOrder[left.Tipo] != typeOrder[right.Tipo] {
			return typeOrder[left.Tipo] < typeOrder[right.Tipo]
		}
		return keyOrder[left.Clave] < keyOrder[right.Clave]
	})
	return out
}

func clavesIncluidas(claves []Clave) map[Clave]bool {
	if len(claves) == 0 {
		return map[Clave]bool{
			ClaveExpuesto: true, ClaveActualizacion: true, ClaveKEV: true,
			ClaveAlertaCSIRT: true, ClaveReferenciaProveedor: true,
			ClaveEPSS: true, ClaveMencionHN: true,
		}
	}
	set := make(map[Clave]bool, len(claves))
	for _, clave := range claves {
		set[clave] = true
	}
	return set
}

func fechaEvidencia(e Evidencia, propia string) string {
	if propia != "" {
		return propia
	}
	return e.FechaEscaneo
}

func interpretarExpuesto(e Evidencia) Afirmacion {
	estadoFuente := e.ExpuestoFuente
	if estadoFuente == "" {
		estadoFuente = Vigente
	}
	a := Afirmacion{
		Clave: ClaveExpuesto,
		Tipo:  HechoLocal,
		Fuente: Fuente{
			Nombre: "ultimo_escaneo",
			Fecha:  fechaEvidencia(e, e.ExpuestoFecha),
		},
	}
	if estadoFuente == Caida {
		a.Estado = SinDatos
		return a
	}
	ambito := strings.ToLower(strings.TrimSpace(e.Escucha))
	if estadoFuente == Respaldo {
		if ambito == "red" || ambito == "todas" || ambito == "loopback" {
			a.Estado = DatoAntiguo
		} else {
			a.Estado = SinDatos
		}
		return a
	}
	switch ambito {
	case "red", "todas":
		a.Estado = Si
		a.Valor = ambito
	case "loopback":
		a.Estado = No
	default:
		a.Estado = SinDatos
	}
	return a
}

func interpretarActualizacion(e Evidencia) Afirmacion {
	estadoFuente := e.ActualizacionFuente
	if estadoFuente == "" {
		estadoFuente = Vigente
	}
	a := Afirmacion{
		Clave: ClaveActualizacion,
		Tipo:  Hecho,
		Fuente: Fuente{
			Nombre: "catalogo",
			Fecha:  fechaEvidencia(e, e.ActualizacionFecha),
		},
	}
	fixed := strings.TrimSpace(e.FixedVersion)
	if estadoFuente == Caida {
		a.Estado = SinDatos
		return a
	}
	if estadoFuente == Respaldo {
		if fixed == "" {
			a.Estado = SinDatos
			return a
		}
		a.Estado = DatoAntiguo
		a.Valor = fixed
		return a
	}
	switch {
	case fixed == "":
		a.Estado = SinDatos
	case e.Afecta:
		a.Estado = Si
		a.Valor = fixed
	default:
		a.Estado = No
	}
	return a
}

func fuenteOficial(nombre, fecha string) Fuente {
	return Fuente{Nombre: nombre, Fecha: fecha}
}

func fechaKV(e Evidencia) string {
	if strings.TrimSpace(e.KEVFecha) != "" {
		return e.KEVFecha
	}
	return e.KEVFechaAlta
}

func interpretarKEV(e Evidencia) (Afirmacion, bool) {
	a := Afirmacion{
		Clave:  ClaveKEV,
		Tipo:   Oficial,
		Fuente: fuenteOficial("kev", e.KEVFecha),
	}
	switch e.KEVFuente {
	case Cargando:
		return Afirmacion{}, false
	case Respaldo:
		a.Estado = DatoAntiguo
		a.Fuente.Fecha = fechaKV(e)
		if e.KEV {
			a.Valor = e.KEVFechaAlta
		}
	case Vigente:
		if e.KEV {
			a.Estado = Si
			a.Valor = e.KEVFechaAlta
		} else {
			a.Estado = No
		}
	default:
		a.Estado = SinDatos
	}
	return a, true
}

func alertaValor(alerta AlertaCSIRT) string {
	parts := make([]string, 0, 4)
	for _, value := range []string{alerta.Code, alerta.Title, alerta.Date, alerta.URL} {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return strings.Join(parts, " · ")
}

func interpretarCSIRT(e Evidencia) (Afirmacion, bool) {
	fecha := e.CSIRTFecha
	if e.CSIRT != nil && strings.TrimSpace(e.CSIRT.Date) != "" {
		fecha = e.CSIRT.Date
	}
	a := Afirmacion{
		Clave:  ClaveAlertaCSIRT,
		Tipo:   Oficial,
		Fuente: fuenteOficial("csirt", fecha),
	}
	switch e.CSIRTFuente {
	case Cargando:
		return Afirmacion{}, false
	case Respaldo:
		a.Estado = DatoAntiguo
		if e.CSIRT != nil {
			a.Valor = alertaValor(*e.CSIRT)
		}
	case Vigente:
		if e.CSIRT != nil {
			a.Estado = Si
			a.Valor = alertaValor(*e.CSIRT)
		} else {
			a.Estado = No
		}
	default:
		a.Estado = SinDatos
	}
	return a, true
}

func interpretarReferencia(e Evidencia) (Afirmacion, bool) {
	a := Afirmacion{
		Clave:  ClaveReferenciaProveedor,
		Tipo:   Oficial,
		Fuente: fuenteOficial("nvd", e.NVDFecha),
	}
	switch e.NVDFuente {
	case Cargando:
		return Afirmacion{}, false
	case Respaldo:
		a.Estado = DatoAntiguo
		if e.ProveedorConocido && e.Proveedor {
			a.Valor = e.ProveedorURL
		}
	case Vigente:
		if !e.ProveedorConocido {
			a.Estado = SinDatos
		} else if e.Proveedor {
			a.Estado = Si
			a.Valor = e.ProveedorURL
		} else {
			a.Estado = No
		}
	default:
		a.Estado = SinDatos
	}
	return a, true
}

func interpretarEPSS(e Evidencia) (Afirmacion, bool) {
	a := Afirmacion{
		Clave:  ClaveEPSS,
		Tipo:   Senal,
		Fuente: fuenteOficial("epss", e.EPSSFecha),
	}
	valor := ""
	if e.EPSS != nil {
		valor = strconv.FormatFloat(*e.EPSS*100, 'f', 2, 64) + "%"
	}
	switch e.EPSSFuente {
	case Cargando:
		return Afirmacion{}, false
	case Respaldo:
		if e.EPSS != nil {
			a.Estado = DatoAntiguo
			a.Valor = valor
		} else {
			a.Estado = SinDatos
		}
	case Vigente:
		if e.EPSS == nil {
			a.Estado = SinDatos
		} else {
			a.Estado = Si
			a.Valor = valor
		}
	default:
		a.Estado = SinDatos
	}
	return a, true
}

func interpretarHN(e Evidencia) (Afirmacion, bool) {
	a := Afirmacion{
		Clave:  ClaveMencionHN,
		Tipo:   Comunidad,
		Fuente: fuenteOficial("hacker_news", e.HNFecha),
	}
	switch e.HNFuente {
	case Cargando:
		return Afirmacion{}, false
	case Respaldo:
		a.Estado = DatoAntiguo
		if e.HNMenciones > 0 {
			a.Valor = strconv.Itoa(e.HNMenciones)
		}
	case Vigente:
		if e.HNMenciones > 0 {
			a.Estado = Si
			a.Valor = strconv.Itoa(e.HNMenciones)
		} else {
			a.Estado = No
		}
	default:
		a.Estado = SinDatos
	}
	return a, true
}
