package audit

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fabian/skad/internal/audit/model"
)

// Límites de salida por observación; el recorte ocurre antes del hash.
const (
	MaxSalidaBytes  = 4096
	MaxSalidaLineas = 80
	MarcaRecorte    = "[recortado]"
)

// PoliticaRedaccion identifica la política de saneamiento aplicada en captura.
const PoliticaRedaccion = "redaccion-v1"

// Observacion es un hecho capturado por un chequeo en un escaneo.
type Observacion = model.Observacion

// NuevaObservacion valida campos obligatorios y sanea la salida en captura.
func NuevaObservacion(host string, capturada time.Time, chequeoID, metodo, salida, versionSkad string, codigoSalida int) (Observacion, error) {
	obs := Observacion{
		Host:              strings.TrimSpace(host),
		CapturadaEn:       capturada.UTC(),
		ChequeoID:         strings.TrimSpace(chequeoID),
		Metodo:            strings.TrimSpace(metodo),
		Salida:            TruncarSalida(Redactar(salida)),
		CodigoSalida:      codigoSalida,
		VersionSkad:       strings.TrimSpace(versionSkad),
		PoliticaRedaccion: PoliticaRedaccion,
	}
	if err := ValidarObservacion(obs); err != nil {
		return Observacion{}, err
	}
	return obs, nil
}

// ValidarObservacion verifica los campos obligatorios de una observación.
func ValidarObservacion(obs Observacion) error {
	switch {
	case obs.Host == "":
		return errors.New("audit: observación sin host")
	case obs.CapturadaEn.IsZero():
		return errors.New("audit: observación sin fecha")
	case obs.ChequeoID == "":
		return errors.New("audit: observación sin chequeo")
	case obs.Metodo == "":
		return errors.New("audit: observación sin método")
	case obs.VersionSkad == "":
		return errors.New("audit: observación sin versión de skad")
	case obs.PoliticaRedaccion == "":
		return errors.New("audit: observación sin política de redacción")
	}
	return nil
}

// TruncarSalida recorta a 80 líneas y 4 KiB con marca visible.
func TruncarSalida(salida string) string {
	lines := strings.Split(salida, "\n")
	recortada := false
	if len(lines) > MaxSalidaLineas {
		lines = lines[:MaxSalidaLineas]
		recortada = true
	}
	out := strings.Join(lines, "\n")
	if len(out) > MaxSalidaBytes {
		out = cortarUTF8(out, MaxSalidaBytes)
		recortada = true
	}
	if !recortada {
		return out
	}
	sufijo := "\n" + MarcaRecorte
	out = strings.TrimRight(out, "\n")
	if len(out)+len(sufijo) > MaxSalidaBytes {
		out = cortarUTF8(out, MaxSalidaBytes-len(sufijo))
	}
	return out + sufijo
}

func cortarUTF8(texto string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(texto) <= maxBytes {
		return texto
	}
	cut := texto[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}
