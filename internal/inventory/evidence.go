package inventory

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fabian/skad/internal/audit"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/priority"
)

// buildAuditEvidence arma observaciones y evaluaciones desde hechos estructurados.
func buildAuditEvidence(bundle *Bundle) ([]audit.Observacion, []audit.Evaluacion) {
	if bundle == nil || bundle.Host == "" || bundle.ScannedAt.IsZero() {
		return nil, nil
	}
	version := bundle.SkadVersion
	if strings.TrimSpace(version) == "" {
		version = "dev"
	}
	host := bundle.Host
	scannedAt := bundle.ScannedAt.UTC()

	observations := make([]audit.Observacion, 0, 4)
	addObs := func(chequeoID, metodo, salida string, codigoSalida int) audit.Observacion {
		obs, err := audit.NuevaObservacion(host, scannedAt, chequeoID, metodo, salida, version, codigoSalida)
		if err != nil {
			return audit.Observacion{}
		}
		obs = audit.EncadenarObservacion("", obs)
		observations = append(observations, obs)
		return obs
	}

	puertos := bundle.Revision.Puertos
	if puertos.ChequeoID == "" {
		puertos = exposure.ChequeoEvidencia{
			ChequeoID:      exposure.ChequeoPuertos,
			Metodo:         "no ejecutado",
			Estado:         exposure.EstadoIncompleto,
			MotivoFaltante: "sin observación de puertos",
		}
	}
	obsPuertos := addObs(puertos.ChequeoID, puertos.Metodo, puertos.Salida, puertos.CodigoSalida)
	exposiciones := exposicionesDeRed(bundle.Findings)

	llaves := bundle.Revision.SSHLlaves
	if llaves.ChequeoID == "" {
		llaves = exposure.ChequeoEvidencia{
			ChequeoID:      exposure.ChequeoSSHLlaves,
			Metodo:         "no ejecutado",
			Estado:         exposure.EstadoIncompleto,
			MotivoFaltante: "sin observación de llaves SSH",
		}
	}
	acceso := bundle.Revision.SSHAccess
	if acceso.ChequeoID == "" {
		acceso = exposure.ChequeoEvidencia{
			ChequeoID:      exposure.ChequeoSSHAcceso,
			Metodo:         "no ejecutado",
			Estado:         exposure.EstadoIncompleto,
			MotivoFaltante: "sin observación de último acceso SSH",
		}
	}
	obsLlaves := addObs(llaves.ChequeoID, llaves.Metodo, llaves.Salida, llaves.CodigoSalida)
	obsAcceso := addObs(acceso.ChequeoID, acceso.Metodo, acceso.Salida, acceso.CodigoSalida)

	revisado := llaves.Estado == exposure.EstadoCompleto &&
		(acceso.Estado == exposure.EstadoCompleto || len(bundle.Revision.Usuarios) == 0)
	fuenteFaltante := unirTexto(llaves.FuenteFaltante, acceso.FuenteFaltante)
	permisoFaltante := unirTexto(llaves.PermisoFaltante, acceso.PermisoFaltante,
		llaves.MotivoFaltante, acceso.MotivoFaltante)
	if !revisado && fuenteFaltante == "" && permisoFaltante == "" {
		fuenteFaltante = "observación SSH incompleta"
	}
	usuarios := make([]audit.UsuarioSSHInactivo, 0, len(bundle.Revision.Inactivos))
	for _, inactivo := range bundle.Revision.Inactivos {
		usuarios = append(usuarios, audit.UsuarioSSHInactivo{
			Clave:   "exposure:ssh-unused:" + inactivo.Usuario,
			Usuario: inactivo.Usuario,
			Ruta:    inactivo.Ruta,
			Fecha:   inactivo.Fecha,
			Fuente:  inactivo.Fuente,
			Nunca:   inactivo.Nunca,
		})
	}

	hechosCVE := hechosCVE(bundle.Candidates, addObs)
	hechos := audit.Hechos{
		Puertos: &audit.ChequeoPuertos{
			ObservacionHash: obsPuertos.Hash,
			Completa:        puertos.Estado == exposure.EstadoCompleto,
			Exposiciones:    exposiciones,
		},
		SSH: &audit.ChequeoSSH{
			ObservacionHash: obsLlaves.Hash,
			AccesoHash:      obsAcceso.Hash,
			Revisado:        revisado,
			Fuente:          acceso.Fuente,
			FuenteFaltante:  fuenteFaltante,
			PermisoFaltante: permisoFaltante,
			Usuarios:        usuarios,
		},
		CVEs: hechosCVE,
	}

	evaluaciones := audit.Evaluar(0, host, scannedAt, hechos)
	if evaluaciones == nil {
		evaluaciones = []audit.Evaluacion{}
	}
	bundle.Observations = observations
	bundle.Evaluations = evaluaciones
	return observations, evaluaciones
}

func exposicionesDeRed(findings []exposure.Finding) []audit.ExposicionRed {
	out := make([]audit.ExposicionRed, 0)
	for _, finding := range findings {
		if finding.Kind != exposure.KindTelnet && finding.Kind != exposure.KindAllInterfaces {
			continue
		}
		ambito := "telnet"
		if finding.Kind == exposure.KindAllInterfaces {
			ambito = "todas"
		}
		out = append(out, audit.ExposicionRed{
			Clave:    finding.ID,
			Servicio: finding.Service,
			Tipo:     finding.Kind,
			Ambito:   ambito,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Clave < out[j].Clave })
	return out
}

func hechosCVE(candidates []priority.Candidate, addObs func(string, string, string, int) audit.Observacion) []audit.HechoCVE {
	ordenados := make([]priority.Candidate, 0)
	for _, candidate := range candidates {
		if candidate.Kind == priority.KindCVE {
			ordenados = append(ordenados, candidate)
		}
	}
	sort.SliceStable(ordenados, func(i, j int) bool { return ordenados[i].Key < ordenados[j].Key })

	out := make([]audit.HechoCVE, 0, len(ordenados))
	for _, candidate := range ordenados {
		salida := fmt.Sprintf("cve=%s producto=%s instalada=%s corregida=%s estado=%s fuente=%s",
			candidate.CVEID, candidate.Service, candidate.InstalledVersion,
			candidate.FixedVersion, candidate.Status, candidate.Source)
		fuente := candidate.Source
		if strings.TrimSpace(fuente) == "" {
			fuente = "desconocida"
		}
		obs := addObs("cve:"+candidate.Key, "fuente:"+fuente, salida, 0)
		out = append(out, audit.HechoCVE{
			Clave:            candidate.Key,
			CVEID:            candidate.CVEID,
			Producto:         candidate.Service,
			VersionInstalada: candidate.InstalledVersion,
			VersionCorregida: candidate.FixedVersion,
			Estado:           candidate.Status,
			Fuente:           candidate.Source,
			ObservacionHash:  obs.Hash,
		})
	}
	return out
}

func unirTexto(partes ...string) string {
	vistos := make(map[string]bool)
	out := make([]string, 0, len(partes))
	for _, parte := range partes {
		parte = strings.TrimSpace(parte)
		if parte == "" || vistos[parte] {
			continue
		}
		vistos[parte] = true
		out = append(out, parte)
	}
	return strings.Join(out, "; ")
}
