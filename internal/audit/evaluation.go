package audit

import (
	"errors"

	"github.com/fabian/skad/internal/audit/model"
)

// CatalogoVersion identifica la versión del catálogo curado embebido.
const CatalogoVersion = "iso27001-2022-ia-v1"

// Estado es el veredicto de una regla para un control.
type Estado = model.Estado

const (
	EstadoCumple   = model.EstadoCumple
	EstadoNoCumple = model.EstadoNoCumple
	EstadoSinDatos = model.EstadoSinDatos
)

// Cobertura indica cuánto del control cubre el chequeo de skad.
type Cobertura = model.Cobertura

const (
	CoberturaParcial = model.CoberturaParcial
	CoberturaNinguna = model.CoberturaNinguna
)

// Evaluacion es el veredicto persistido de una regla sobre hechos del escaneo.
type Evaluacion = model.Evaluacion

// ClaveEvaluacion arma la clave estable de una evaluación.
func ClaveEvaluacion(escaneoID int64, reglaID, sujeto string) string {
	return model.ClaveEvaluacion(escaneoID, reglaID, sujeto)
}

// CompletarEvaluacion fija el escaneo real y recalcula la clave estable.
func CompletarEvaluacion(ev *Evaluacion, escaneoID int64) {
	model.CompletarEvaluacion(ev, escaneoID)
}

// ValidarEvaluacion verifica los campos obligatorios de una evaluación.
func ValidarEvaluacion(ev Evaluacion) error {
	switch {
	case ev.Host == "":
		return errors.New("audit: evaluación sin host")
	case ev.EvaluadaEn.IsZero():
		return errors.New("audit: evaluación sin fecha")
	case ev.ControlID == "":
		return errors.New("audit: evaluación sin control")
	case ev.ReglaID == "":
		return errors.New("audit: evaluación sin regla")
	case ev.ReglaVersion < 1:
		return errors.New("audit: evaluación sin versión de regla")
	case ev.CatalogoVersion == "":
		return errors.New("audit: evaluación sin versión de catálogo")
	case ev.Estado == "":
		return errors.New("audit: evaluación sin estado")
	case ev.Cobertura == "":
		return errors.New("audit: evaluación sin cobertura")
	case ev.Titulo == "" || ev.Sujeto == "":
		return errors.New("audit: evaluación sin título o sujeto")
	}
	return nil
}
