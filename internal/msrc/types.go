// Package msrc consulta MSRC Security Update Guide y detecta CVEs de Windows
// comparando el build instalado con el que corrige.
package msrc

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Source identifica la opinión de MSRC en el catálogo.
const Source = "msrc"

// Product es la clave del producto host en el catálogo compartido.
const Product = "windows"

// Vulnerability es la metadata de una CVE en MSRC.
type Vulnerability struct {
	CVEID       string  `json:"cveNumber"`
	Title       string  `json:"cveTitle"`
	Severity    string  `json:"severity"`
	BaseScore   float64 `json:"baseScore"`
	Vector      string  `json:"vectorString,omitempty"`
	ReleaseDate string  `json:"releaseDate,omitempty"`
	Exploited   bool    `json:"exploited,omitempty"`
}

// UnmarshalJSON acepta baseScore como número o texto y exploited como bool o texto.
func (v *Vulnerability) UnmarshalJSON(data []byte) error {
	type rawVulnerability struct {
		CVEID       string          `json:"cveNumber"`
		Title       string          `json:"cveTitle"`
		Severity    string          `json:"severity"`
		BaseScore   json.RawMessage `json:"baseScore"`
		Vector      string          `json:"vectorString,omitempty"`
		ReleaseDate string          `json:"releaseDate,omitempty"`
		Exploited   json.RawMessage `json:"exploited,omitempty"`
	}
	var raw rawVulnerability
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	score, err := flexibleScore(raw.BaseScore)
	if err != nil {
		return err
	}
	exploited, err := flexibleBool(raw.Exploited)
	if err != nil {
		return err
	}
	*v = Vulnerability{
		CVEID:       raw.CVEID,
		Title:       raw.Title,
		Severity:    raw.Severity,
		BaseScore:   score,
		Vector:      raw.Vector,
		ReleaseDate: raw.ReleaseDate,
		Exploited:   exploited,
	}
	return nil
}

func flexibleScore(raw json.RawMessage) (float64, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return 0, nil
	}
	if strings.HasPrefix(text, `"`) {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return 0, err
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return 0, nil
		}
		score, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return 0, fmt.Errorf("msrc: baseScore inválido %q: %w", value, err)
		}
		return score, nil
	}
	var score float64
	if err := json.Unmarshal(raw, &score); err != nil {
		return 0, fmt.Errorf("msrc: baseScore inválido: %w", err)
	}
	return score, nil
}

func flexibleBool(raw json.RawMessage) (bool, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return false, nil
	}
	if strings.HasPrefix(text, `"`) {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "", "no", "false", "0":
			return false, nil
		case "yes", "true", "1":
			return true, nil
		default:
			return false, fmt.Errorf("msrc: exploited inválido %q", value)
		}
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, fmt.Errorf("msrc: exploited inválido: %w", err)
	}
	return value, nil
}

// KBArticle enlaza el boletín que corrige una fila afectada.
type KBArticle struct {
	Article          string `json:"article,omitempty"`
	ArticleName      string `json:"articleName,omitempty"`
	FixedBuildNumber string `json:"fixedBuildNumber,omitempty"`
}

// ArticleID devuelve el KB del artículo anidado.
func (a KBArticle) ArticleID() string {
	if a.Article != "" {
		return a.Article
	}
	return a.ArticleName
}

// AffectedProduct es una fila de affectedProduct para una línea/arquitectura.
type AffectedProduct struct {
	CVEID            string      `json:"cveNumber"`
	BaseProductName  string      `json:"baseProductName"`
	Product          string      `json:"product,omitempty"`
	Architecture     string      `json:"architecture"`
	FixedBuildNumber string      `json:"fixedBuildNumber"`
	Article          string      `json:"article,omitempty"`
	KBArticles       []KBArticle `json:"kbArticles,omitempty"`
}

// ArticleID devuelve el KB de la fila, venga como campo o como lista.
func (a AffectedProduct) ArticleID() string {
	if a.Article != "" {
		return a.Article
	}
	if len(a.KBArticles) > 0 {
		return a.KBArticles[0].ArticleID()
	}
	return ""
}

// Dataset es la entrada de metadata y productos afectados de una consulta.
type Dataset struct {
	Vulnerabilities []Vulnerability
	Affected        []AffectedProduct
	FetchedAt       time.Time
}

type vulnerabilityPage struct {
	Value    []Vulnerability `json:"value"`
	NextLink string          `json:"@odata.nextLink"`
}

type affectedPage struct {
	Value    []AffectedProduct `json:"value"`
	NextLink string            `json:"@odata.nextLink"`
}
