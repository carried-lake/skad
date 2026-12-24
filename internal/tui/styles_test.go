package tui

import (
	"fmt"
	"image/color"
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"

	"github.com/fabian/skad/internal/catalog"
)

func colorHex(c color.Color) string {
	if c == nil {
		return ""
	}
	r, g, b, _ := c.RGBA()
	return fmt.Sprintf("#%02x%02x%02x", r>>8, g>>8, b>>8)
}

func TestPaletaSemantica(t *testing.T) {
	cases := []struct {
		name  string
		style interface{ GetForeground() color.Color }
		want  string
	}{
		{"header", styleHeader, paletteHeader},
		{"footer key", styleFooterKey, paletteFocus},
		{"footer text", styleFooterText, paletteMuted},
		{"ok", styleOK, paletteOK},
		{"warning", styleWarning, paletteWarning},
		{"danger", styleDanger, paletteDanger},
		{"info", styleInfo, paletteInfo},
		{"official", styleOfficial, paletteHeader},
		{"signal", styleSignal, paletteWarning},
		{"community", styleCommunity, paletteCommunity},
		{"link", styleLink, paletteLink},
		{"rule", styleRule, paletteRule},
		{"text bold", styleTextBold, paletteText},
	}

	for _, tc := range cases {
		if got := colorHex(tc.style.GetForeground()); got != tc.want {
			t.Errorf("%s: color = %s, quiero %s", tc.name, got, tc.want)
		}
	}

	if got := colorHex(styleSelected.GetBackground()); got != paletteSelected {
		t.Errorf("selección: fondo = %s, quiero %s", got, paletteSelected)
	}
}

func TestPanelActivoVerdeEInactivoGris(t *testing.T) {
	if got := colorHex(panelStyle(true).GetBorderTopForeground()); got != paletteFocus {
		t.Errorf("panel activo: borde = %s, quiero %s", got, paletteFocus)
	}
	if got := colorHex(panelStyle(false).GetBorderTopForeground()); got != paletteBlur {
		t.Errorf("panel inactivo: borde = %s, quiero %s", got, paletteBlur)
	}
}

func TestSeveridadTieneColorPropio(t *testing.T) {
	cases := map[string]string{
		"CRÍTICA": paletteDanger,
		"ALTA":    paletteDanger,
		"MEDIA":   paletteWarning,
		"BAJA":    paletteInfo,
		"S/D":     paletteMuted,
	}
	for severity, want := range cases {
		if got := colorHex(severityStyle(severity).GetForeground()); got != want {
			t.Errorf("%s: color = %s, quiero %s", severity, got, want)
		}
	}
}

func renderTrueColor(value string) string {
	var builder strings.Builder
	writer := &colorprofile.Writer{Forward: &builder, Profile: colorprofile.TrueColor}
	_, _ = writer.WriteString(value)
	return builder.String()
}

func TestFilaInventarioUsaColorDeSeveridad(t *testing.T) {
	model := testModel()
	row := func(severity string) string {
		return renderTrueColor(model.renderCVERow(catalog.CVE{
			CVEID: "CVE-2026-0002", Product: "apache2", Severity: severity,
			Status: "afecta", Summary: "resumen", FixedVersion: "2.4.67-1",
		}, false, 80))
	}
	baja := row("BAJA")
	critica := row("CRÍTICA")
	if baja == critica {
		t.Fatalf("BAJA y CRÍTICA comparten color:\n%s\n%s", baja, critica)
	}
	if !strings.Contains(baja, "125;207;255") {
		t.Fatalf("BAJA no usa paletteInfo:\n%q", baja)
	}
	if !strings.Contains(critica, "247;118;142") {
		t.Fatalf("CRÍTICA no usa paletteDanger:\n%q", critica)
	}
}
