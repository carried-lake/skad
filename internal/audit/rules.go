package audit

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fabian/skad/internal/detect"
)

// Hechos son los datos estructurados del escaneo que consumen las reglas.
type Hechos struct {
	Puertos *ChequeoPuertos
	SSH     *ChequeoSSH
	CVEs    []HechoCVE
}

// ChequeoPuertos resume la observación de puertos en escucha.
type ChequeoPuertos struct {
	ObservacionHash string
	Completa        bool
	Exposiciones    []ExposicionRed
}

// ExposicionRed es un servicio expuesto en la red.
type ExposicionRed struct {
	Clave    string
	Servicio string
	Tipo     string
	Ambito   string
}

// ChequeoSSH resume llaves y último acceso de usuarios SSH.
type ChequeoSSH struct {
	ObservacionHash string
	AccesoHash      string
	Revisado        bool
	Fuente          string
	FuenteFaltante  string
	PermisoFaltante string
	Usuarios        []UsuarioSSHInactivo
}

// UsuarioSSHInactivo es un usuario con llaves sobre el umbral de inactividad.
type UsuarioSSHInactivo struct {
	Clave   string
	Usuario string
	Ruta    string
	Fecha   string
	Fuente  string
	Nunca   bool
}

// HechoCVE son los datos estructurados de una CVE evaluada.
type HechoCVE struct {
	Clave            string
	CVEID            string
	Producto         string
	VersionInstalada string
	VersionCorregida string
	Estado           string
	Fuente           string
	ObservacionHash  string
}

// DefinicionRegla identifica una regla versionada.
type DefinicionRegla struct {
	ID        string
	Version   int
	ControlID string
}

// ResultadoRegla es la salida pura de una regla antes de persistirse.
type ResultadoRegla struct {
	Sujeto          string
	Titulo          string
	Estado          Estado
	EvidenciaHashes []string
	DatosFaltantes  []string
}

// Opciones permite fijar versiones al evaluar (usado por tests de versionado).
type Opciones struct {
	CatalogoVersion string
	Versiones       map[string]int
}

var definiciones = []DefinicionRegla{
	{ID: "A.8.20:exposicion-red", Version: 1, ControlID: "A.8.20"},
	{ID: "A.8.5:ssh-sin-uso", Version: 1, ControlID: "A.8.5"},
	{ID: "A.8.8:cve", Version: 1, ControlID: "A.8.8"},
}

// DefinicionesRegla devuelve las reglas del catálogo cubierto.
func DefinicionesRegla() []DefinicionRegla {
	return append([]DefinicionRegla(nil), definiciones...)
}

// Evaluar aplica las reglas vigentes a los hechos del escaneo.
func Evaluar(escaneoID int64, host string, evaluadaEn time.Time, hechos Hechos) []Evaluacion {
	return EvaluarConOpciones(escaneoID, host, evaluadaEn, hechos, Opciones{})
}

// EvaluarConOpciones aplica las reglas con versiones explícitas.
func EvaluarConOpciones(escaneoID int64, host string, evaluadaEn time.Time, hechos Hechos, opts Opciones) []Evaluacion {
	evaluadaEn = evaluadaEn.UTC()
	catalogoVersion := opts.CatalogoVersion
	if catalogoVersion == "" {
		catalogoVersion = CatalogoVersion
	}
	resultados := []struct {
		regla     DefinicionRegla
		controles []ResultadoRegla
	}{
		{definiciones[0], EvaluarA820(hechos)},
		{definiciones[1], EvaluarA85(hechos)},
		{definiciones[2], EvaluarA88(hechos)},
	}

	out := make([]Evaluacion, 0)
	for _, item := range resultados {
		control, ok := ControlPorID(item.regla.ControlID)
		if !ok || control.Cobertura == CoberturaNinguna {
			continue
		}
		version := item.regla.Version
		if opts.Versiones != nil && opts.Versiones[item.regla.ID] > 0 {
			version = opts.Versiones[item.regla.ID]
		}
		for _, resultado := range item.controles {
			ev := Evaluacion{
				Clave:           ClaveEvaluacion(escaneoID, item.regla.ID, resultado.Sujeto),
				EscaneoID:       escaneoID,
				Host:            host,
				EvaluadaEn:      evaluadaEn,
				ControlID:       item.regla.ControlID,
				ReglaID:         item.regla.ID,
				ReglaVersion:    version,
				CatalogoVersion: catalogoVersion,
				Estado:          resultado.Estado,
				Cobertura:       control.Cobertura,
				EvidenciaHashes: append([]string(nil), resultado.EvidenciaHashes...),
				DatosFaltantes:  append([]string(nil), resultado.DatosFaltantes...),
				Titulo:          resultado.Titulo,
				Sujeto:          resultado.Sujeto,
			}
			out = append(out, ev)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Clave < out[j].Clave })
	return out
}

// EvaluarA820 decide la exposición de red (Telnet y todas las interfaces).
func EvaluarA820(h Hechos) []ResultadoRegla {
	if h.Puertos == nil || !h.Puertos.Completa {
		return []ResultadoRegla{{
			Sujeto: "puertos", Titulo: "Exposición de red sin datos",
			Estado: EstadoSinDatos, EvidenciaHashes: hashesValidos(hashDePuertos(h)),
			DatosFaltantes: []string{"sin observación de puertos utilizable en el escaneo"},
		}}
	}
	if len(h.Puertos.Exposiciones) == 0 {
		return []ResultadoRegla{{
			Sujeto: "puertos", Titulo: "Exposición de red revisada",
			Estado: EstadoCumple, EvidenciaHashes: hashesValidos(h.Puertos.ObservacionHash),
			DatosFaltantes: []string{"firewall, NAT e IP pública quedan fuera del chequeo"},
		}}
	}
	out := make([]ResultadoRegla, 0, len(h.Puertos.Exposiciones))
	for _, exp := range h.Puertos.Exposiciones {
		sujeto := exp.Clave
		if sujeto == "" {
			sujeto = "exposure:" + exp.Tipo + ":" + exp.Servicio
		}
		titulo := fmt.Sprintf("Servicio expuesto en todas las interfaces: %s", exp.Servicio)
		if exp.Tipo == "telnet" {
			titulo = fmt.Sprintf("Telnet expuesto: %s", exp.Servicio)
		}
		out = append(out, ResultadoRegla{
			Sujeto: sujeto, Titulo: titulo, Estado: EstadoNoCumple,
			EvidenciaHashes: hashesValidos(h.Puertos.ObservacionHash),
			DatosFaltantes: []string{
				"si el firewall bloquea el acceso externo",
				"NAT e IP pública quedan fuera del chequeo",
			},
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Sujeto < out[j].Sujeto })
	return out
}

func hashDePuertos(h Hechos) string {
	if h.Puertos == nil {
		return ""
	}
	return h.Puertos.ObservacionHash
}

// EvaluarA85 decide accesos SSH con llaves sin uso sobre el umbral.
func EvaluarA85(h Hechos) []ResultadoRegla {
	if h.SSH == nil {
		return []ResultadoRegla{{
			Sujeto: "ssh-acceso", Titulo: "Acceso SSH sin uso sin datos",
			Estado:         EstadoSinDatos,
			DatosFaltantes: []string{"sin observación de acceso SSH"},
		}}
	}
	if h.SSH.FuenteFaltante != "" || h.SSH.PermisoFaltante != "" {
		datos := []string{"fuente de últimos accesos faltante: " + h.SSH.FuenteFaltante}
		if h.SSH.PermisoFaltante != "" {
			datos = append(datos, "permiso faltante: "+h.SSH.PermisoFaltante)
		}
		return []ResultadoRegla{{
			Sujeto: "ssh-acceso", Titulo: "Acceso SSH sin uso sin datos",
			Estado:          EstadoSinDatos,
			EvidenciaHashes: hashesValidos(h.SSH.ObservacionHash, h.SSH.AccesoHash),
			DatosFaltantes:  datos,
		}}
	}
	if len(h.SSH.Usuarios) == 0 {
		return []ResultadoRegla{{
			Sujeto: "ssh-acceso", Titulo: "Acceso SSH sin uso revisado",
			Estado:          EstadoCumple,
			EvidenciaHashes: hashesValidos(h.SSH.ObservacionHash, h.SSH.AccesoHash),
			DatosFaltantes:  []string{"no verifica rotación de claves ni si la cuenta sigue siendo necesaria"},
		}}
	}
	out := make([]ResultadoRegla, 0, len(h.SSH.Usuarios))
	for _, usuario := range h.SSH.Usuarios {
		fecha := usuario.Fecha
		if usuario.Nunca || fecha == "" {
			fecha = "sin conexiones registradas"
		}
		fuente := usuario.Fuente
		if fuente == "" {
			fuente = h.SSH.Fuente
		}
		sujeto := usuario.Clave
		if sujeto == "" {
			sujeto = "exposure:ssh-unused:" + usuario.Usuario
		}
		out = append(out, ResultadoRegla{
			Sujeto: sujeto,
			Titulo: fmt.Sprintf("Usuario SSH inactivo: %s · último acceso %s · fuente %s",
				usuario.Usuario, fecha, fuente),
			Estado:          EstadoNoCumple,
			EvidenciaHashes: hashesValidos(h.SSH.ObservacionHash, h.SSH.AccesoHash),
			DatosFaltantes:  []string{"no verifica si la cuenta sigue siendo necesaria"},
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Sujeto < out[j].Sujeto })
	return out
}

// EvaluarA88 decide si una CVE está afectada, cubierta o sin datos.
func EvaluarA88(h Hechos) []ResultadoRegla {
	if len(h.CVEs) == 0 {
		return nil
	}
	out := make([]ResultadoRegla, 0, len(h.CVEs))
	for _, cve := range h.CVEs {
		sujeto := cve.Clave
		if sujeto == "" {
			sujeto = "cve:" + cve.CVEID + ":" + cve.Producto
		}
		evidencia := hashesValidos(cve.ObservacionHash)
		switch {
		case strings.TrimSpace(cve.Fuente) == "":
			out = append(out, ResultadoRegla{
				Sujeto: sujeto, Titulo: "CVE sin datos: " + cve.CVEID,
				Estado: EstadoSinDatos, EvidenciaHashes: evidencia,
				DatosFaltantes: []string{"falta la fuente de la CVE"},
			})
			continue
		case strings.TrimSpace(cve.VersionInstalada) == "":
			out = append(out, ResultadoRegla{
				Sujeto: sujeto, Titulo: "CVE sin datos: " + cve.CVEID,
				Estado: EstadoSinDatos, EvidenciaHashes: evidencia,
				DatosFaltantes: []string{"falta la versión instalada"},
			})
			continue
		}
		estado := strings.TrimSpace(cve.Estado)
		if estado != "" && !strings.EqualFold(estado, "afecta") {
			out = append(out, ResultadoRegla{
				Sujeto: sujeto, Titulo: fmt.Sprintf("%s no afecta a %s", cve.CVEID, cve.Producto),
				Estado: EstadoCumple, EvidenciaHashes: evidencia,
			})
			continue
		}
		corregida := strings.TrimSpace(cve.VersionCorregida)
		if corregida == "" {
			out = append(out, ResultadoRegla{
				Sujeto: sujeto, Titulo: fmt.Sprintf("CVE afectada: %s en %s", cve.CVEID, cve.Producto),
				Estado: EstadoNoCumple, EvidenciaHashes: evidencia,
				DatosFaltantes: []string{"la fuente no publica versión corregida"},
			})
			continue
		}
		instalada := strings.TrimSpace(cve.VersionInstalada)
		if !startsDigit(instalada) || !startsDigit(corregida) {
			out = append(out, ResultadoRegla{
				Sujeto: sujeto, Titulo: "CVE sin datos: " + cve.CVEID,
				Estado: EstadoSinDatos, EvidenciaHashes: evidencia,
				DatosFaltantes: []string{"versión instalada o corregida no comparable"},
			})
			continue
		}
		if detect.Vercmp(instalada, corregida) >= 0 {
			out = append(out, ResultadoRegla{
				Sujeto: sujeto,
				Titulo: fmt.Sprintf("CVE cubierta: %s · %s instalada %s · corregida %s",
					cve.CVEID, cve.Producto, instalada, corregida),
				Estado: EstadoCumple, EvidenciaHashes: evidencia,
			})
			continue
		}
		out = append(out, ResultadoRegla{
			Sujeto: sujeto,
			Titulo: fmt.Sprintf("CVE afectada: %s en %s · instalada %s · corrige %s · fuente %s",
				cve.CVEID, cve.Producto, instalada, corregida, cve.Fuente),
			Estado: EstadoNoCumple, EvidenciaHashes: evidencia,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Sujeto < out[j].Sujeto })
	return out
}

func startsDigit(value string) bool {
	return value != "" && value[0] >= '0' && value[0] <= '9'
}

func hashesValidos(hashes ...string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(hashes))
	for _, hash := range hashes {
		if hash == "" || seen[hash] {
			continue
		}
		seen[hash] = true
		out = append(out, hash)
	}
	return out
}
