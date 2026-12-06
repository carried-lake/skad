// Package msrc consulta MSRC Security Update Guide y detecta CVEs de Windows
// comparando el build instalado con el que corrige.
package msrc

import "time"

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

// KBArticle enlaza el boletín que corrige una fila afectada.
type KBArticle struct {
	Article string `json:"article"`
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
		return a.KBArticles[0].Article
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
