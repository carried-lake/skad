package tui

import "charm.land/lipgloss/v2"

// Paleta de la demo, inspirada en lazygit. Los colores viven acá para que el
// resto de la vista solo use nombres semánticos: foco/ok verde, header azul,
// selección gris azulada y severidades con su propio color.
const (
	paletteFocus     = "#9ece6a"
	paletteBlur      = "#565f89"
	paletteHeader    = "#7aa2f7"
	paletteText      = "#c0caf5"
	paletteMuted     = "#8b93b8"
	paletteSelected  = "#2a2e3a"
	paletteOK        = "#9ece6a"
	paletteWarning   = "#e0af68"
	paletteDanger    = "#f7768e"
	paletteInfo      = "#7dcfff"
	paletteCommunity = "#bb9af7"
	paletteLink      = "#8fb0ff"
	paletteRule      = "#454869"
)

var (
	colorFocus     = lipgloss.Color(paletteFocus)
	colorBlur      = lipgloss.Color(paletteBlur)
	colorHeader    = lipgloss.Color(paletteHeader)
	colorText      = lipgloss.Color(paletteText)
	colorMuted     = lipgloss.Color(paletteMuted)
	colorSelected  = lipgloss.Color(paletteSelected)
	colorOK        = lipgloss.Color(paletteOK)
	colorWarning   = lipgloss.Color(paletteWarning)
	colorDanger    = lipgloss.Color(paletteDanger)
	colorInfo      = lipgloss.Color(paletteInfo)
	colorCommunity = lipgloss.Color(paletteCommunity)
	colorLink      = lipgloss.Color(paletteLink)
	colorRule      = lipgloss.Color(paletteRule)

	styleTitle      = lipgloss.NewStyle().Bold(true)
	styleHeader     = lipgloss.NewStyle().Bold(true).Foreground(colorHeader)
	styleMuted      = lipgloss.NewStyle().Foreground(colorMuted)
	styleLabel      = lipgloss.NewStyle().Foreground(colorMuted)
	styleText       = lipgloss.NewStyle().Foreground(colorText)
	styleOK         = lipgloss.NewStyle().Foreground(colorOK).Bold(true)
	styleWarning    = lipgloss.NewStyle().Foreground(colorWarning).Bold(true)
	styleDanger     = lipgloss.NewStyle().Foreground(colorDanger).Bold(true)
	styleInfo       = lipgloss.NewStyle().Foreground(colorInfo)
	styleOfficial   = lipgloss.NewStyle().Foreground(colorHeader)
	styleSignal     = lipgloss.NewStyle().Foreground(colorWarning)
	styleCommunity  = lipgloss.NewStyle().Foreground(colorCommunity)
	styleTextBold   = lipgloss.NewStyle().Foreground(colorText).Bold(true)
	styleLink       = lipgloss.NewStyle().Foreground(colorLink).Underline(true)
	styleRule       = lipgloss.NewStyle().Foreground(colorRule)
	styleSelected   = lipgloss.NewStyle().Background(colorSelected).Foreground(colorText)
	styleActiveTab  = lipgloss.NewStyle().Bold(true).Foreground(colorFocus).Underline(true)
	styleFooterKey  = lipgloss.NewStyle().Foreground(colorFocus).Bold(true)
	styleFooterText = lipgloss.NewStyle().Foreground(colorMuted)
)

// panelStyle concentra el borde de los paneles: redondeado, verde en el panel
// activo y gris cuando el foco está en el otro.
func panelStyle(active bool) lipgloss.Style {
	borderColor := colorBlur
	if active {
		borderColor = colorFocus
	}
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderColor)
}
