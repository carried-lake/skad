package tui

import (
	"fmt"
	"image/color"
	"testing"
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
		"ALTA":  paletteDanger,
		"MEDIA": paletteWarning,
		"BAJA":  paletteInfo,
		"S/D":   paletteMuted,
	}
	for severity, want := range cases {
		if got := colorHex(severityStyle(severity).GetForeground()); got != want {
			t.Errorf("%s: color = %s, quiero %s", severity, got, want)
		}
	}
}
