package ingest

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/fabian/skad/internal/watchlist"
)

const (
	maxHostLen    = 253
	maxAgentLen   = 253
	maxServiceLen = 200
)

var hostPattern = regexp.MustCompile(`^[a-z0-9._-]{1,253}$`)

type wirePayload struct {
	ContractVersion int       `json:"contract_version"`
	Host            string    `json:"host"`
	AgentID         string    `json:"agent_id"`
	ScannedAt       string    `json:"scanned_at"`
	Services        []Service `json:"services"`
	Sources         []Source  `json:"sources"`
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

	return Payload{
		ContractVersion: raw.ContractVersion,
		Host:            host,
		AgentID:         agentID,
		ScannedAt:       scannedAt,
		Services:        servicios,
		Sources:         raw.Sources,
	}, nil
}

func validarVersion(version int) error {
	if version != ContractVersion {
		return fmt.Errorf("%w: recibida %d (soportada %d)",
			ErrVersionDesconocida, version, ContractVersion)
	}
	return nil
}

func validarHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if len(host) > maxHostLen || !hostPattern.MatchString(host) {
		return "", fmt.Errorf("%w: %q fuera de [A-Za-z0-9._-]", ErrHostInvalido, raw)
	}
	return host, nil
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
