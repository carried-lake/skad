package nvd

import (
	"testing"
	"time"
)

func TestEnglishDescription(t *testing.T) {
	descs := []description{
		{Lang: "es", Value: "Desc en español"},
		{Lang: "en", Value: "English desc"},
	}
	if got := englishDescription(descs); got != "English desc" {
		t.Fatalf("got %q, want English desc", got)
	}
}

func TestEnglishDescriptionFallback(t *testing.T) {
	descs := []description{{Lang: "fr", Value: "Seulement français"}}
	if got := englishDescription(descs); got != "Seulement français" {
		t.Fatalf("got %q, want fallback", got)
	}
	if got := englishDescription(nil); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestBaseSeverity(t *testing.T) {
	m := metrics{
		CVSSMetricV31: []cvssMetric{{CVSSData: cvssData{BaseSeverity: "HIGH"}}},
		CVSSMetricV40: []cvssMetric{{CVSSData: cvssData{BaseSeverity: "CRITICAL"}}},
	}
	if got := baseSeverity(m); got != "HIGH" {
		t.Fatalf("got %q, want HIGH (v3.1 tiene prioridad)", got)
	}
	if got := baseSeverity(metrics{}); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestBaseSeverityV2EnMetrica(t *testing.T) {
	m := metrics{CVSSMetricV2: []cvssMetric{{
		CVSSData:     cvssData{BaseScore: 7.5},
		BaseSeverity: "HIGH",
	}}}
	if got := baseSeverity(m); got != "HIGH" {
		t.Fatalf("got %q, want HIGH desde baseSeverity de la métrica v2", got)
	}
}

func TestCVSSPrioridad(t *testing.T) {
	m := metrics{
		CVSSMetricV31: []cvssMetric{{CVSSData: cvssData{
			BaseScore:    9.8,
			VectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			BaseSeverity: "CRITICAL",
		}}},
		CVSSMetricV40: []cvssMetric{{CVSSData: cvssData{
			BaseScore:    10,
			VectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			BaseSeverity: "CRITICAL",
		}}},
	}

	score, vector := cvssScoreVector(m)
	if score == nil || *score != 9.8 {
		t.Fatalf("score = %v, esperado 9.8 de v3.1", score)
	}
	if vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("vector = %q, esperado el de v3.1", vector)
	}
	if got := baseSeverity(m); got != "CRITICAL" {
		t.Fatalf("severidad = %q, esperado CRITICAL", got)
	}
}

func TestCVSSFallbackV2(t *testing.T) {
	m := metrics{CVSSMetricV2: []cvssMetric{{
		CVSSData: cvssData{
			BaseScore:    7.5,
			VectorString: "AV:N/AC:L/Au:N/C:P/I:P/A:P",
		},
		BaseSeverity: "HIGH",
	}}}

	score, vector := cvssScoreVector(m)
	if score == nil || *score != 7.5 {
		t.Fatalf("score = %v, esperado 7.5 de v2", score)
	}
	if vector != "AV:N/AC:L/Au:N/C:P/I:P/A:P" {
		t.Fatalf("vector = %q, esperado el de v2", vector)
	}
}

func TestCVSSVacio(t *testing.T) {
	score, vector := cvssScoreVector(metrics{})
	if score != nil || vector != "" {
		t.Fatalf("score/vector = %v/%q, esperado nil y vacío", score, vector)
	}
	if got := baseSeverity(metrics{}); got != "" {
		t.Fatalf("severidad = %q, esperado vacía", got)
	}
}

func TestCVSSScoreCeroEsValido(t *testing.T) {
	m := metrics{CVSSMetricV31: []cvssMetric{{CVSSData: cvssData{
		BaseScore:    0,
		VectorString: "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
	}}}}

	score, vector := cvssScoreVector(m)
	if score == nil || *score != 0 {
		t.Fatalf("score = %v, esperado puntero a 0", score)
	}
	if vector == "" {
		t.Fatal("vector vacío, esperado el vector v3.1")
	}
}

func TestParseProduct(t *testing.T) {
	if got := parseProduct("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"); got != "product" {
		t.Fatalf("got %q, want product", got)
	}
	if got := parseProduct("cpe:2.3:a:vendor"); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
	if got := parseProduct("cpe:2.3:a:vendor:*:1.0:*:*:*:*:*:*:*"); got != "" {
		t.Fatalf("got %q, want empty para product comodín", got)
	}
}

func TestParseCPEEscapedColon(t *testing.T) {
	vendor, product, ok := parseCPE(`cpe:2.3:a:foo\:bar:baz:1.0:*:*:*:*:*:*:*`)
	if !ok {
		t.Fatal("parseCPE devolvió ok=false")
	}
	if vendor != "foo:bar" || product != "baz" {
		t.Fatalf("vendor/product = %q/%q, esperado foo:bar/baz", vendor, product)
	}
}

func TestParseProductsTodosLosCPE(t *testing.T) {
	c := cve{
		ID: "CVE-2024-1",
		Configurations: []configuration{{Nodes: []node{{CPEMatch: []cpeMatch{
			{Criteria: "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"},
			{Criteria: "cpe:2.3:a:php:php:8.2.0:*:*:*:*:*:*:*"},
		}}}}},
	}

	got := mapCVE(c)
	if len(got.Products) != 2 {
		t.Fatalf("productos = %d, esperado 2", len(got.Products))
	}
	if got.Vendor != "apache" || got.Product != "http_server" {
		t.Fatalf("vendor/product = %q/%q, esperado apache/http_server", got.Vendor, got.Product)
	}
	if got.Products[1].Vendor != "php" || got.Products[1].Product != "php" {
		t.Fatalf("segundo producto = %+v", got.Products[1])
	}
	if got.Products[1].CPE != "cpe:2.3:a:php:php:8.2.0:*:*:*:*:*:*:*" {
		t.Fatalf("CPE del segundo producto = %q", got.Products[1].CPE)
	}
}

func TestParseProductsIgnoraCPEIncompleto(t *testing.T) {
	c := cve{
		ID: "CVE-2024-2",
		Configurations: []configuration{{Nodes: []node{{CPEMatch: []cpeMatch{
			{Criteria: "cpe:2.3:a:vendor"},
			{Criteria: "cpe:2.3:a:*:product:1.0:*:*:*:*:*:*:*"},
			{Criteria: "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"},
		}}}}},
	}

	got := mapCVE(c)
	if len(got.Products) != 1 {
		t.Fatalf("productos = %d, esperado 1 tras descartar los inválidos", len(got.Products))
	}
	if got.Vendor != "apache" || got.Product != "http_server" {
		t.Fatalf("vendor/product = %q/%q", got.Vendor, got.Product)
	}
}

func TestParseProductsSinCPEUsaAffected(t *testing.T) {
	c := cve{
		ID: "CVE-2024-3",
		Affected: []affected{{AffectedData: []affectedData{
			{Vendor: "PostgreSQL", Product: "PostgreSQL Server"},
		}}},
	}

	got := mapCVE(c)
	if len(got.Products) != 1 {
		t.Fatalf("productos = %d, esperado 1 desde affected", len(got.Products))
	}
	if got.Vendor != "postgresql" || got.Product != "postgresql" {
		t.Fatalf("vendor/product = %q/%q, esperado postgresql/postgresql", got.Vendor, got.Product)
	}
}

func TestParseProductsAffectedCanonicalizaCNA(t *testing.T) {
	casos := []struct {
		vendor, product         string
		wantVendor, wantProduct string
	}{
		{"PHP Group", "PHP", "php", "php"},
		{"Apache Software Foundation", "Apache HTTP Server", "apache", "http_server"},
		{"Apache Software Foundation", "Apache Tomcat", "apache", "apache tomcat"},
		{"Linux", "Linux", "linux", "linux_kernel"},
		{"PostgreSQL", "PostgreSQL Server", "postgresql", "postgresql"},
	}
	for _, caso := range casos {
		c := cve{
			ID: "CVE-2026-9999",
			Affected: []affected{{AffectedData: []affectedData{{
				Vendor: caso.vendor, Product: caso.product,
			}}}},
		}
		got := mapCVE(c)
		if len(got.Products) != 1 || got.Vendor != caso.wantVendor ||
			got.Product != caso.wantProduct {
			t.Fatalf("%s/%s = %+v, esperado %s/%s",
				caso.vendor, caso.product, got.Products, caso.wantVendor, caso.wantProduct)
		}
	}
}

func TestParseProductsDeduplica(t *testing.T) {
	c := cve{
		ID: "CVE-2024-4",
		Configurations: []configuration{{Nodes: []node{{CPEMatch: []cpeMatch{
			{Criteria: "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"},
			{Criteria: "cpe:2.3:a:apache:http_server:2.4.59:*:*:*:*:*:*:*"},
		}}}}},
	}

	got := mapCVE(c)
	if len(got.Products) != 1 {
		t.Fatalf("productos = %d, esperado 1 deduplicado", len(got.Products))
	}
	if got.Products[0].CPE != "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*" {
		t.Fatalf("CPE = %q, esperado el primero", got.Products[0].CPE)
	}
}

func TestLastModified(t *testing.T) {
	c := cve{
		ID:           "CVE-2024-5",
		Published:    "2024-01-02T15:04:05.123",
		LastModified: "2024-02-03T04:05:06.789",
	}

	got := mapCVE(c)
	want := time.Date(2024, 2, 3, 4, 5, 6, 789000000, time.UTC)
	if !got.LastModified.Equal(want) {
		t.Fatalf("LastModified = %v, esperado %v", got.LastModified, want)
	}

	c.LastModified = "garbage"
	if !mapCVE(c).LastModified.IsZero() {
		t.Fatal("LastModified inválido debería quedar en cero")
	}
}

func TestParseTime(t *testing.T) {
	got := parseTime("2024-01-02T15:04:05.123")
	want := time.Date(2024, 1, 2, 15, 4, 5, 123000000, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if !parseTime("garbage").IsZero() {
		t.Fatalf("esperado zero time")
	}
}
