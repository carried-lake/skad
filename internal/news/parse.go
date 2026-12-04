package news

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Alert es una alerta del CSIRT ya normalizada.
type Alert struct {
	Code         string
	Title        string
	URL          string
	Date         time.Time
	IncidentType string
	CVEs         []string
}

const alertBaseURL = "https://csirt.gob.cl/alertas/"

var cvePattern = regexp.MustCompile(`(?i)^CVE-[0-9]{4}-[0-9]+$`)

type alertDocument struct {
	Count int          `json:"count"`
	Items *[]alertItem `json:"items"`
}

type alertItem struct {
	Code            string `json:"code"`
	Title           string `json:"title"`
	Date            string `json:"date"`
	IncidentType    string `json:"incident_type"`
	Vulnerabilities []struct {
		Code string `json:"code"`
	} `json:"vulnerabilities"`
}

// ParseAlerts traduce la respuesta de la API v1; un sobre sin items es error.
func ParseAlerts(data []byte) ([]Alert, error) {
	var doc alertDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("formato inesperado: %w", err)
	}
	if doc.Items == nil {
		return nil, fmt.Errorf("formato inesperado: sin items")
	}

	alerts := make([]Alert, 0, len(*doc.Items))
	for index, item := range *doc.Items {
		alert, err := parseAlert(item)
		if err != nil {
			return nil, fmt.Errorf("formato inesperado: alerta %d: %w", index, err)
		}
		alerts = append(alerts, alert)
	}
	return alerts, nil
}

func parseAlert(item alertItem) (Alert, error) {
	code := strings.TrimSpace(item.Code)
	if code == "" {
		return Alert{}, fmt.Errorf("sin código")
	}
	date, err := time.Parse(time.RFC3339, strings.TrimSpace(item.Date))
	if err != nil {
		return Alert{}, fmt.Errorf("fecha %q", item.Date)
	}

	return Alert{
		Code:         code,
		Title:        strings.TrimSpace(item.Title),
		URL:          alertBaseURL + strings.ToLower(code) + "/",
		Date:         date,
		IncidentType: strings.TrimSpace(item.IncidentType),
		CVEs:         parseCVEs(item),
	}, nil
}

func parseCVEs(item alertItem) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(item.Vulnerabilities))
	for _, vulnerability := range item.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(vulnerability.Code))
		if !cvePattern.MatchString(id) || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
