package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// Registro es una entrada de la cadena de integridad para verificar.
type Registro struct {
	Tipo         string
	ID           int64
	HashAnterior string
	Hash         string
	Observacion  *Observacion
	Evaluacion   *Evaluacion
}

// Rotura describe la primera inconsistencia encontrada en la cadena.
type Rotura struct {
	Tipo     string `json:"tipo"`
	ID       int64  `json:"id"`
	Motivo   string `json:"motivo"`
	Esperado string `json:"esperado,omitempty"`
	Actual   string `json:"actual,omitempty"`
}

type observacionCanonica struct {
	Tipo              string `json:"tipo"`
	Host              string `json:"host"`
	CapturadaEn       string `json:"capturada_en"`
	ChequeoID         string `json:"chequeo_id"`
	Metodo            string `json:"metodo"`
	Salida            string `json:"salida"`
	CodigoSalida      int    `json:"codigo_salida"`
	VersionSkad       string `json:"version_skad"`
	PoliticaRedaccion string `json:"politica_redaccion"`
}

type evaluacionCanonica struct {
	Tipo            string    `json:"tipo"`
	Clave           string    `json:"clave"`
	Host            string    `json:"host"`
	EvaluadaEn      string    `json:"evaluada_en"`
	ControlID       string    `json:"control_id"`
	ReglaID         string    `json:"regla_id"`
	ReglaVersion    int       `json:"regla_version"`
	CatalogoVersion string    `json:"catalogo_version"`
	Estado          Estado    `json:"estado"`
	Cobertura       Cobertura `json:"cobertura"`
	EvidenciaHashes []string  `json:"evidencia_hashes"`
	DatosFaltantes  []string  `json:"datos_faltantes"`
	Titulo          string    `json:"titulo"`
	Sujeto          string    `json:"sujeto"`
}

// HashObservacion calcula el SHA-256 canónico de una observación.
func HashObservacion(obs Observacion) string {
	canon := observacionCanonica{
		Tipo:              "observacion",
		Host:              obs.Host,
		CapturadaEn:       tiempoCanonico(obs.CapturadaEn),
		ChequeoID:         obs.ChequeoID,
		Metodo:            obs.Metodo,
		Salida:            obs.Salida,
		CodigoSalida:      obs.CodigoSalida,
		VersionSkad:       obs.VersionSkad,
		PoliticaRedaccion: obs.PoliticaRedaccion,
	}
	return hashCanonico(canon)
}

// HashEvaluacion calcula el SHA-256 canónico de una evaluación.
func HashEvaluacion(ev Evaluacion) string {
	hashes := append([]string(nil), ev.EvidenciaHashes...)
	sort.Strings(hashes)
	faltantes := append([]string(nil), ev.DatosFaltantes...)
	canon := evaluacionCanonica{
		Tipo:            "evaluacion",
		Clave:           ev.Clave,
		Host:            ev.Host,
		EvaluadaEn:      tiempoCanonico(ev.EvaluadaEn),
		ControlID:       ev.ControlID,
		ReglaID:         ev.ReglaID,
		ReglaVersion:    ev.ReglaVersion,
		CatalogoVersion: ev.CatalogoVersion,
		Estado:          ev.Estado,
		Cobertura:       ev.Cobertura,
		EvidenciaHashes: hashes,
		DatosFaltantes:  faltantes,
		Titulo:          ev.Titulo,
		Sujeto:          ev.Sujeto,
	}
	return hashCanonico(canon)
}

func tiempoCanonico(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func hashCanonico(value any) string {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return ""
	}
	data := strings.TrimSuffix(buffer.String(), "\n")
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// EncadenarObservacion fija hash_anterior y hash propio.
func EncadenarObservacion(hashAnterior string, obs Observacion) Observacion {
	obs.HashAnterior = hashAnterior
	obs.Hash = HashObservacion(obs)
	return obs
}

// EncadenarEvaluacion fija hash_anterior y hash propio.
func EncadenarEvaluacion(hashAnterior string, ev Evaluacion) Evaluacion {
	ev.HashAnterior = hashAnterior
	ev.Hash = HashEvaluacion(ev)
	return ev
}

// VerificarCadena recalcula hashes y enlaces sin modificar los registros.
func VerificarCadena(registros []Registro) *Rotura {
	prev := ""
	for _, registro := range registros {
		if registro.HashAnterior != prev {
			return &Rotura{
				Tipo:     registro.Tipo,
				ID:       registro.ID,
				Motivo:   "hash anterior no coincide",
				Esperado: prev,
				Actual:   registro.HashAnterior,
			}
		}
		esperado := hashEsperado(registro)
		if registro.Hash != esperado {
			return &Rotura{
				Tipo:     registro.Tipo,
				ID:       registro.ID,
				Motivo:   "hash del registro no coincide",
				Esperado: esperado,
				Actual:   registro.Hash,
			}
		}
		prev = registro.Hash
	}
	return nil
}

func hashEsperado(registro Registro) string {
	switch registro.Tipo {
	case "observacion":
		if registro.Observacion != nil {
			return HashObservacion(*registro.Observacion)
		}
	case "evaluacion":
		if registro.Evaluacion != nil {
			return HashEvaluacion(*registro.Evaluacion)
		}
	}
	return ""
}
