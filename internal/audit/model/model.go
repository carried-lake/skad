// Package model contiene los tipos persistibles de la evidencia auditable.
package model

import (
	"fmt"
	"time"
)

// Estado es el veredicto de una regla para un control.
type Estado string

const (
	EstadoCumple   Estado = "cumple"
	EstadoNoCumple Estado = "no cumple"
	EstadoSinDatos Estado = "sin datos"
)

// Emitible informa si la evaluación genera brief para un agente.
func (e Estado) Emitible() bool {
	return e == EstadoNoCumple || e == EstadoSinDatos
}

// Cobertura indica cuánto del control cubre el chequeo de skad.
type Cobertura string

const (
	CoberturaParcial Cobertura = "parcial"
	CoberturaNinguna Cobertura = "ninguna"
)

// Observacion es un hecho capturado por un chequeo en un escaneo.
type Observacion struct {
	ID                int64     `json:"id,omitempty"`
	EscaneoID         int64     `json:"scan_id,omitempty"`
	Host              string    `json:"host"`
	CapturadaEn       time.Time `json:"capturada_en"`
	ChequeoID         string    `json:"chequeo_id"`
	Metodo            string    `json:"metodo"`
	Salida            string    `json:"salida"`
	CodigoSalida      int       `json:"codigo_salida"`
	VersionSkad       string    `json:"version_skad"`
	PoliticaRedaccion string    `json:"politica_redaccion"`
	HashAnterior      string    `json:"hash_anterior,omitempty"`
	Hash              string    `json:"hash,omitempty"`
	Secuencia         int64     `json:"-"`
}

// Evaluacion es el veredicto persistido de una regla sobre hechos del escaneo.
type Evaluacion struct {
	ID              int64     `json:"id,omitempty"`
	Clave           string    `json:"clave"`
	EscaneoID       int64     `json:"scan_id"`
	Host            string    `json:"host"`
	EvaluadaEn      time.Time `json:"evaluada_en"`
	ControlID       string    `json:"control_id"`
	ReglaID         string    `json:"regla_id"`
	ReglaVersion    int       `json:"regla_version"`
	CatalogoVersion string    `json:"catalogo_version"`
	Estado          Estado    `json:"estado"`
	Cobertura       Cobertura `json:"cobertura"`
	EvidenciaHashes []string  `json:"evidencia_hashes"`
	DatosFaltantes  []string  `json:"datos_faltantes,omitempty"`
	Titulo          string    `json:"titulo"`
	Sujeto          string    `json:"sujeto"`
	HashAnterior    string    `json:"hash_anterior,omitempty"`
	Hash            string    `json:"hash,omitempty"`
	Secuencia       int64     `json:"-"`
}

// ClaveEvaluacion arma la clave estable de una evaluación.
func ClaveEvaluacion(escaneoID int64, reglaID, sujeto string) string {
	return fmt.Sprintf("ev:%d:%s:%s", escaneoID, reglaID, sujeto)
}

// CompletarEvaluacion fija el escaneo real y recalcula la clave estable.
func CompletarEvaluacion(ev *Evaluacion, escaneoID int64) {
	ev.EscaneoID = escaneoID
	ev.Clave = ClaveEvaluacion(escaneoID, ev.ReglaID, ev.Sujeto)
}
