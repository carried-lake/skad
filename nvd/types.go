package nvd

import (
	"strings"
	"time"
)

type CVE struct {
	ID          string
	Description string
	Severity    string
	Product     string
	Published   time.Time
}

type vulnerability struct {
	CVE cve `json:"cve"`
}

type cve struct {
	ID             string          `json:"id"`
	Published      string          `json:"published"`
	VulnStatus     string          `json:"vulnStatus"`
	Descriptions   []description   `json:"descriptions"`
	Metrics        metrics         `json:"metrics"`
	Configurations []configuration `json:"configurations"`
	Affected       []affected      `json:"affected"`
}

type description struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type metrics struct {
	CVSSMetricV31 []cvssMetric `json:"cvssMetricV31"`
	CVSSMetricV40 []cvssMetric `json:"cvssMetricV40"`
	CVSSMetricV30 []cvssMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []cvssMetric `json:"cvssMetricV2"`
}

type cvssMetric struct {
	CVSSData cvssData `json:"cvssData"`
}

type cvssData struct {
	BaseSeverity string `json:"baseSeverity"`
}

type configuration struct {
	Nodes []node `json:"nodes"`
}

type node struct {
	CPEMatch []cpeMatch `json:"cpeMatch"`
}

type cpeMatch struct {
	Criteria string `json:"criteria"`
}

type affected struct {
	AffectedData []affectedData `json:"affectedData"`
}

type affectedData struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

func mapCVE(c cve) CVE {
	return CVE{
		ID:          c.ID,
		Description: englishDescription(c.Descriptions),
		Severity:    baseSeverity(c.Metrics),
		Product:     firstProduct(c.Affected, c.Configurations),
		Published:   parseTime(c.Published),
	}
}

func englishDescription(descs []description) string {
	for _, d := range descs {
		if d.Lang == "en" && d.Value != "" {
			return d.Value
		}
	}
	if len(descs) > 0 {
		return descs[0].Value
	}
	return ""
}

func baseSeverity(m metrics) string {
	groups := [][]cvssMetric{m.CVSSMetricV31, m.CVSSMetricV40, m.CVSSMetricV30, m.CVSSMetricV2}
	for _, g := range groups {
		for _, cm := range g {
			if cm.CVSSData.BaseSeverity != "" {
				return cm.CVSSData.BaseSeverity
			}
		}
	}
	return ""
}

func firstProduct(affected []affected, configs []configuration) string {
	for _, a := range affected {
		for _, d := range a.AffectedData {
			if d.Product != "" {
				return d.Product
			}
			if d.Vendor != "" {
				return d.Vendor
			}
		}
	}

	for _, cfg := range configs {
		for _, n := range cfg.Nodes {
			for _, cm := range n.CPEMatch {
				if p := parseProduct(cm.Criteria); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

func parseProduct(criteria string) string {
	parts := strings.Split(criteria, ":")
	if len(parts) > 4 && parts[4] != "" {
		return parts[4]
	}
	return ""
}

func parseTime(s string) time.Time {
	layouts := []string{
		"2006-01-02T15:04:05.000",
		"2006-01-02T15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
