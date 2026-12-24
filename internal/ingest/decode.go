package ingest

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fabian/skad/internal/triage"
	"github.com/fabian/skad/internal/watchlist"
)

const (
	maxHostLen            = 253
	maxAgentLen           = 253
	maxServiceLen         = 200
	maxOSFieldLen         = 200
	maxFindingKeyLen      = 200
	maxFindingCVEIDLen    = 128
	maxFindingVersion     = 200
	maxFindingFixed       = 200
	maxFindingSeverity    = 32
	maxFindingEvidence    = 500
	maxFindingSourceLen   = 100
	maxFindingKindLen     = 32
	maxFindingPriorityLen = 16
	maxFindingKEVDateLen  = 32
	maxTriageKeyLen       = 200
	maxTriageNoteLen      = 1000
)

var hostPattern = regexp.MustCompile(`^[a-z0-9._-]{1,253}$`)

type wireTriageEntry struct {
	Key       string `json:"key"`
	State     string `json:"state"`
	Note      string `json:"note"`
	UpdatedAt string `json:"updated_at"`
}

type wirePayload struct {
	ContractVersion int                `json:"contract_version"`
	Host            string             `json:"host"`
	AgentID         string             `json:"agent_id"`
	ScannedAt       string             `json:"scanned_at"`
	Services        []Service          `json:"services"`
	Sources         []Source           `json:"sources"`
	Findings        *[]Finding         `json:"findings"`
	Triage          *[]wireTriageEntry `json:"triage"`
	Distro          string             `json:"distro"`
	OSName          string             `json:"os_name"`
	OSVersion       string             `json:"os_version"`
	OSBuild         string             `json:"os_build"`
	OSArchitecture  string             `json:"os_architecture"`
	PackageBackend  string             `json:"package_backend"`
	PackageSource   string             `json:"package_source"`
}

// Decode valida el JSON del escáner y lo devuelve normalizado.
func Decode(r io.Reader) (Payload, error) {
	var raw wirePayload
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return Payload{}, fmt.Errorf("%w: %w", ErrContrato, err)
	}

	if err := validarVersion(raw.ContractVersion); err != nil {
		return Payload{}, err
	}
	host, err := validarHost(raw.Host)
	if err != nil {
		return Payload{}, err
	}
	agentID, err := validarAgentID(raw.AgentID)
	if err != nil {
		return Payload{}, err
	}
	scannedAt, err := validarFecha(raw.ScannedAt)
	if err != nil {
		return Payload{}, err
	}
	servicios, err := validarServicios(raw.Services)
	if err != nil {
		return Payload{}, err
	}
	metadatos, err := validarMetadatosSO(raw)
	if err != nil {
		return Payload{}, err
	}
	hallazgos := make([]Finding, 0)
	var triageEntries *[]triage.Entry
	if raw.ContractVersion == 3 {
		if raw.Findings == nil {
			return Payload{}, fmt.Errorf("%w: findings es obligatorio en v3", ErrHallazgoInvalido)
		}
		hallazgos, err = validarHallazgos(*raw.Findings)
		if err != nil {
			return Payload{}, err
		}
		triageEntries, err = validarTriage(raw.Triage)
		if err != nil {
			return Payload{}, err
		}
	}

	return Payload{
		ContractVersion: raw.ContractVersion,
		Host:            host,
		AgentID:         agentID,
		ScannedAt:       scannedAt,
		Services:        servicios,
		Sources:         raw.Sources,
		Findings:        hallazgos,
		Triage:          triageEntries,
		Distro:          metadatos.Distro,
		OSName:          metadatos.OSName,
		OSVersion:       metadatos.OSVersion,
		OSBuild:         metadatos.OSBuild,
		OSArchitecture:  metadatos.OSArchitecture,
		PackageBackend:  metadatos.PackageBackend,
		PackageSource:   metadatos.PackageSource,
	}, nil
}

type metadatosSO struct {
	Distro         string
	OSName         string
	OSVersion      string
	OSBuild        string
	OSArchitecture string
	PackageBackend string
	PackageSource  string
}

func validarMetadatosSO(raw wirePayload) (metadatosSO, error) {
	var out metadatosSO
	campos := []struct {
		nombre string
		valor  string
		dest   *string
	}{
		{"distro", raw.Distro, &out.Distro},
		{"os_name", raw.OSName, &out.OSName},
		{"os_version", raw.OSVersion, &out.OSVersion},
		{"os_build", raw.OSBuild, &out.OSBuild},
		{"os_architecture", raw.OSArchitecture, &out.OSArchitecture},
		{"package_backend", raw.PackageBackend, &out.PackageBackend},
		{"package_source", raw.PackageSource, &out.PackageSource},
	}
	for _, campo := range campos {
		valor, err := validarMetadatoSO(campo.nombre, campo.valor)
		if err != nil {
			return metadatosSO{}, err
		}
		*campo.dest = valor
	}
	return out, nil
}

func validarMetadatoSO(campo, raw string) (string, error) {
	valor := strings.TrimSpace(raw)
	if utf8.RuneCountInString(valor) > maxOSFieldLen ||
		strings.IndexFunc(valor, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: %s inválido", ErrOSInvalido, campo)
	}
	return valor, nil
}

func validarVersion(version int) error {
	if version != 2 && version != ContractVersion {
		return fmt.Errorf("%w: recibida %d (soportadas 2 y %d)",
			ErrVersionDesconocida, version, ContractVersion)
	}
	return nil
}

func validarHallazgos(raw []Finding) ([]Finding, error) {
	hallazgos := make([]Finding, 0, len(raw))
	vistos := make(map[string]bool, len(raw))
	for _, finding := range raw {
		validado, err := validarHallazgo(finding)
		if err != nil {
			return nil, err
		}
		if vistos[validado.Key] {
			return nil, fmt.Errorf("%w: key duplicada %q", ErrHallazgoInvalido, validado.Key)
		}
		vistos[validado.Key] = true
		hallazgos = append(hallazgos, validado)
	}
	return hallazgos, nil
}

func validarHallazgo(raw Finding) (Finding, error) {
	key, err := textoHallazgo("key", raw.Key, maxFindingKeyLen, true)
	if err != nil {
		return Finding{}, err
	}
	kind, err := validarKindHallazgo(raw.Kind)
	if err != nil {
		return Finding{}, err
	}
	esExposicion := kind != "cve"
	cveID, err := textoHallazgo("cve_id", raw.CVEID, maxFindingCVEIDLen, !esExposicion)
	if err != nil {
		return Finding{}, err
	}
	serviceRaw, err := textoHallazgo("service", raw.Service, maxServiceLen, true)
	if err != nil {
		return Finding{}, err
	}
	service := watchlist.Normalizar(serviceRaw)
	if !nombreServicioValido(service) {
		return Finding{}, fmt.Errorf("%w: service %q inválido", ErrHallazgoInvalido, raw.Service)
	}
	version, err := textoHallazgo("version", raw.Version, maxFindingVersion, !esExposicion)
	if err != nil {
		return Finding{}, err
	}
	fixed, err := textoHallazgo("fixed_version", raw.FixedVersion, maxFindingFixed, false)
	if err != nil {
		return Finding{}, err
	}
	severity, err := textoHallazgo("severity", raw.Severity, maxFindingSeverity, true)
	if err != nil {
		return Finding{}, err
	}
	evidence, err := textoHallazgo("evidence", raw.Evidence, maxFindingEvidence, true)
	if err != nil {
		return Finding{}, err
	}
	source, err := textoHallazgo("source", raw.Source, maxFindingSourceLen, false)
	if err != nil {
		return Finding{}, err
	}
	priority, err := validarPriorityHallazgo(raw.Priority)
	if err != nil {
		return Finding{}, err
	}
	kevAdded, err := textoHallazgo("kev_added", raw.KEVDateAdded, maxFindingKEVDateLen, false)
	if err != nil {
		return Finding{}, err
	}
	epss, err := validarProbabilidad("epss", raw.EPSS)
	if err != nil {
		return Finding{}, err
	}
	epssPercentile, err := validarProbabilidad("epss_percentile", raw.EPSSPercentile)
	if err != nil {
		return Finding{}, err
	}
	return Finding{
		Key:            key,
		Kind:           kind,
		CVEID:          cveID,
		Service:        service,
		Version:        version,
		FixedVersion:   fixed,
		Severity:       severity,
		Evidence:       evidence,
		Source:         source,
		Priority:       priority,
		Exposed:        raw.Exposed,
		KEV:            raw.KEV,
		KEVDateAdded:   kevAdded,
		EPSS:           epss,
		EPSSPercentile: epssPercentile,
	}, nil
}

func validarKindHallazgo(raw string) (string, error) {
	valor := strings.ToLower(strings.TrimSpace(raw))
	if valor == "" {
		return "cve", nil
	}
	if utf8.RuneCountInString(valor) > maxFindingKindLen ||
		strings.IndexFunc(valor, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: kind inválido", ErrHallazgoInvalido)
	}
	switch valor {
	case "cve", "telnet", "ssh-unused", "all-interfaces":
		return valor, nil
	default:
		return "", fmt.Errorf("%w: kind %q inválido", ErrHallazgoInvalido, raw)
	}
}

func validarPriorityHallazgo(raw string) (string, error) {
	valor := strings.ToLower(strings.TrimSpace(raw))
	if valor == "" {
		return "", nil
	}
	if utf8.RuneCountInString(valor) > maxFindingPriorityLen ||
		strings.IndexFunc(valor, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: priority inválido", ErrHallazgoInvalido)
	}
	switch valor {
	case "actuar", "revisar":
		return valor, nil
	default:
		return "", fmt.Errorf("%w: priority %q inválido", ErrHallazgoInvalido, raw)
	}
}

func validarProbabilidad(campo string, raw *float64) (*float64, error) {
	if raw == nil {
		return nil, nil
	}
	valor := *raw
	if math.IsNaN(valor) || math.IsInf(valor, 0) || valor < 0 || valor > 1 {
		return nil, fmt.Errorf("%w: %s fuera de rango [0,1]", ErrHallazgoInvalido, campo)
	}
	return &valor, nil
}

func validarTriage(raw *[]wireTriageEntry) (*[]triage.Entry, error) {
	if raw == nil {
		return nil, nil
	}
	entries := make([]triage.Entry, 0, len(*raw))
	vistos := make(map[string]bool, len(*raw))
	for _, item := range *raw {
		key := strings.TrimSpace(item.Key)
		if key == "" {
			return nil, fmt.Errorf("%w: key obligatoria", ErrTriageInvalido)
		}
		if utf8.RuneCountInString(key) > maxTriageKeyLen ||
			strings.IndexFunc(key, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("%w: key inválida", ErrTriageInvalido)
		}
		if vistos[key] {
			return nil, fmt.Errorf("%w: key duplicada %q", ErrTriageInvalido, key)
		}
		vistos[key] = true
		state, err := triage.Parse(item.State)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrTriageInvalido, err)
		}
		note, err := textoNotaTriage(item.Note)
		if err != nil {
			return nil, err
		}
		updatedRaw := strings.TrimSpace(item.UpdatedAt)
		if updatedRaw == "" {
			return nil, fmt.Errorf("%w: updated_at obligatorio", ErrTriageInvalido)
		}
		updated, err := time.Parse(time.RFC3339, updatedRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: updated_at inválido", ErrTriageInvalido)
		}
		entries = append(entries, triage.Entry{
			Key:       key,
			State:     state,
			Note:      note,
			UpdatedAt: updated.UTC(),
		})
	}
	return &entries, nil
}

func textoNotaTriage(raw string) (string, error) {
	note := strings.TrimSpace(raw)
	if utf8.RuneCountInString(note) > maxTriageNoteLen {
		return "", fmt.Errorf("%w: note excede %d caracteres", ErrTriageInvalido, maxTriageNoteLen)
	}
	for _, r := range note {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return "", fmt.Errorf("%w: note inválida", ErrTriageInvalido)
		}
	}
	return note, nil
}

func textoHallazgo(campo, raw string, max int, required bool) (string, error) {
	valor := strings.TrimSpace(raw)
	if required && valor == "" {
		return "", fmt.Errorf("%w: %s obligatorio", ErrHallazgoInvalido, campo)
	}
	if utf8.RuneCountInString(valor) > max ||
		strings.IndexFunc(valor, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: %s inválido", ErrHallazgoInvalido, campo)
	}
	return valor, nil
}

// NormalizarHost valida y normaliza un host de escaneo a minúsculas.
func NormalizarHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if len(host) > maxHostLen || !hostPattern.MatchString(host) {
		return "", fmt.Errorf("%w: %q fuera de [A-Za-z0-9._-]", ErrHostInvalido, raw)
	}
	return host, nil
}

func validarHost(raw string) (string, error) {
	return NormalizarHost(raw)
}

func validarAgentID(raw string) (string, error) {
	agentID := strings.ToLower(strings.TrimSpace(raw))
	if len(agentID) > maxAgentLen || !hostPattern.MatchString(agentID) {
		return "", fmt.Errorf("%w: agent_id %q fuera de [A-Za-z0-9._-]",
			ErrAgenteInvalido, raw)
	}
	return agentID, nil
}

func validarFecha(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, fmt.Errorf("%w: scanned_at es obligatorio", ErrFechaAusente)
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %q no es RFC 3339", ErrFechaAusente, raw)
	}
	return parsed.UTC(), nil
}

func validarServicios(raw []Service) ([]Service, error) {
	servicios := make([]Service, 0, len(raw))
	for _, service := range raw {
		name := watchlist.Normalizar(service.Name)
		if !nombreServicioValido(name) {
			return nil, fmt.Errorf("%w: nombre %q inválido", ErrServicioInvalido, service.Name)
		}
		service.Name = name
		if service.CPE != nil {
			cpe := CPE{
				Vendor:  watchlist.Normalizar(service.CPE.Vendor),
				Product: watchlist.Normalizar(service.CPE.Product),
			}
			if cpe.Vendor == "" || cpe.Product == "" {
				return nil, fmt.Errorf("%w: cpe incompleto en %q", ErrServicioInvalido, name)
			}
			service.CPE = &cpe
		}
		servicios = append(servicios, service)
	}
	return servicios, nil
}

func nombreServicioValido(name string) bool {
	if name == "" || len(name) > maxServiceLen || strings.Contains(name, "/") {
		return false
	}
	return strings.IndexFunc(name, unicode.IsControl) < 0
}
