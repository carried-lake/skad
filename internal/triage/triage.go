// Package triage define los estados con los que una persona silencia o
// clasifica un hallazgo del escáner.
package triage

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// State es el estado de triage de un hallazgo.
type State string

const (
	Nuevo          State = "nuevo"
	EnRevision     State = "en_revision"
	Mitigado       State = "mitigado"
	RiesgoAceptado State = "riesgo_aceptado"
)

var (
	// ErrEstadoInvalido indica un estado que no existe.
	ErrEstadoInvalido = errors.New("triage: estado inválido")
	// ErrClaveVacia indica una entrada sin clave de hallazgo.
	ErrClaveVacia = errors.New("triage: clave vacía")
)

// Entry es el estado guardado para una clave de hallazgo.
type Entry struct {
	Key       string    `json:"key"`
	State     State     `json:"state"`
	Note      string    `json:"note,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Parse normaliza el nombre de un estado y devuelve el valor canónico.
func Parse(value string) (State, error) {
	switch normalize(value) {
	case "nuevo":
		return Nuevo, nil
	case "enrevision":
		return EnRevision, nil
	case "mitigado":
		return Mitigado, nil
	case "riesgoaceptado":
		return RiesgoAceptado, nil
	default:
		return "", fmt.Errorf("%w %q: usa nuevo, en_revision, mitigado o riesgo_aceptado",
			ErrEstadoInvalido, value)
	}
}

// Normalize valida y limpia la entrada antes de guardarla.
func (e Entry) Normalize() (Entry, error) {
	key := strings.TrimSpace(e.Key)
	if key == "" {
		return Entry{}, ErrClaveVacia
	}
	state, err := Parse(string(e.State))
	if err != nil {
		return Entry{}, err
	}
	e.Key = key
	e.State = state
	e.Note = strings.TrimSpace(e.Note)
	return e, nil
}

// Alertar indica si el estado permite un aviso inmediato.
func (s State) Alertar() bool {
	return s.OrNew() == Nuevo
}

// EnResumen indica si el estado cuenta como activo en el resumen diario.
func (s State) EnResumen() bool {
	switch s.OrNew() {
	case Nuevo, EnRevision:
		return true
	default:
		return false
	}
}

// Silenciado indica si el estado oculta el hallazgo de los avisos.
func (s State) Silenciado() bool {
	switch s.OrNew() {
	case Mitigado, RiesgoAceptado:
		return true
	default:
		return false
	}
}

// OrNew devuelve Nuevo cuando el estado está vacío.
func (s State) OrNew() State {
	if s == "" {
		return Nuevo
	}
	return s
}

// Label devuelve el nombre legible para la CLI y la TUI.
func (s State) Label() string {
	switch s.OrNew() {
	case EnRevision:
		return "EN REVISIÓN"
	case Mitigado:
		return "MITIGADO"
	case RiesgoAceptado:
		return "RIESGO ACEPTADO"
	default:
		return "NUEVO"
	}
}

func normalize(value string) string {
	replacer := strings.NewReplacer(
		"_", "", " ", "", "-", "",
		"á", "a", "é", "e", "í", "i", "ó", "o", "ú", "u",
	)
	return replacer.Replace(strings.ToLower(strings.TrimSpace(value)))
}
