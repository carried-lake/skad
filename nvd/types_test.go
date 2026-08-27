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

func TestParseProduct(t *testing.T) {
	if got := parseProduct("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"); got != "product" {
		t.Fatalf("got %q, want product", got)
	}
	if got := parseProduct("cpe:2.3:a:vendor"); got != "" {
		t.Fatalf("got %q, want empty", got)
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
