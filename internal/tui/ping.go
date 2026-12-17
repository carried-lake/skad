package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// Ping es la mascota de skad: un cursor de bloque con cara y barra de estado.
type pingMood int

const (
	pingCalm     pingMood = iota // hallazgos para revisar, nada urgente
	pingScanning                 // descubrimiento o recarga en curso
	pingAlert                    // algo para actuar o una exposición
	pingClean                    // escaneo limpio: nada para revisar
)

const (
	// pingWidth y pingHeight fijan la geometría del dibujo.
	pingWidth  = 12
	pingHeight = 6
	// pingBarWidth es el ancho de la barra de estado bajo los corchetes.
	pingBarWidth = 6
	// pingFrameCount es la cantidad de cuadros de la animación de escaneo.
	pingFrameCount = 4
	// pingGap separa a Ping del texto de la cabecera.
	pingGap = 2
	// pingMinWidth y pingMinHeight evitan quitarle filas a los paneles.
	pingMinWidth  = 100
	pingMinHeight = 45
)

var (
	pingScanningEyes = [...]string{"  oo", " oo ", "oo  ", " oo "}
	pingScanningBar  = [...]int{4, 5, 6, 5}
)

// pingTone es el color semántico de cada tramo del dibujo.
type pingTone int

const (
	toneArms  pingTone = iota // corchetes
	toneFace                  // contorno del cursor, ojos y boca
	toneOK                    // barra en orden
	toneAlert                 // barra en alerta
	toneOff                   // tramo de barra pendiente
)

type pingSeg struct {
	text string
	tone pingTone
}

// pingMood decide el ánimo a partir del estado del modelo.
func (m Model) pingMood() pingMood {
	switch {
	case m.loading:
		return pingScanning
	case len(m.report.Actuar) > 0 || len(m.findings) > 0:
		return pingAlert
	case len(m.report.Revisar) == 0:
		return pingClean
	default:
		return pingCalm
	}
}

// showPing indica si la cabecera tiene espacio para el dibujo.
func (m Model) showPing() bool {
	return m.width >= pingMinWidth && m.height >= pingMinHeight
}

// pingRow arma una fila del cursor entre corchetes.
func pingRow(inner []pingSeg) []pingSeg {
	out := []pingSeg{{" [ ", toneArms}}
	out = append(out, inner...)
	return append(out, pingSeg{" ] ", toneArms})
}

// pingBar centra la barra de estado bajo los corchetes.
func pingBar(bar []pingSeg) []pingSeg {
	line := []pingSeg{{"   ", toneFace}}
	line = append(line, bar...)
	return append(line, pingSeg{"   ", toneFace})
}

// pingArt devuelve las seis líneas del dibujo como tramos con tono.
func pingArt(mood pingMood) [][]pingSeg {
	return pingArtFrame(mood, 0)
}

func normalizarPingFrame(frame int) int {
	frame %= pingFrameCount
	if frame < 0 {
		frame += pingFrameCount
	}
	return frame
}

func pingBarSegs(relleno int) []pingSeg {
	segs := make([]pingSeg, 0, 2)
	if relleno > 0 {
		segs = append(segs, pingSeg{strings.Repeat("=", relleno), toneOK})
	}
	if resto := pingBarWidth - relleno; resto > 0 {
		segs = append(segs, pingSeg{strings.Repeat("-", resto), toneOff})
	}
	return segs
}

func pingArtFrame(mood pingMood, frame int) [][]pingSeg {
	top := []pingSeg{{strings.Repeat(" ", pingWidth), toneFace}}
	eyes, mouth := " oo ", " -- "
	bar := []pingSeg{{strings.Repeat("=", pingBarWidth), toneOK}}

	switch mood {
	case pingScanning:
		frame = normalizarPingFrame(frame)
		eyes = pingScanningEyes[frame]
		bar = pingBarSegs(pingScanningBar[frame])
	case pingAlert:
		top = []pingSeg{{"     ", toneFace}, {"!", toneAlert}, {"      ", toneFace}}
		eyes, mouth = " OO ", " () "
		bar = []pingSeg{{"======", toneAlert}}
	case pingClean:
		top = []pingSeg{{"     ", toneFace}, {"v", toneOK}, {"      ", toneFace}}
		eyes, mouth = " ^^ ", " \\/ "
	}

	return [][]pingSeg{
		top,
		pingRow([]pingSeg{{".----.", toneFace}}),
		pingRow([]pingSeg{{"|" + eyes + "|", toneFace}}),
		pingRow([]pingSeg{{"|" + mouth + "|", toneFace}}),
		pingRow([]pingSeg{{"'----'", toneFace}}),
		pingBar(bar),
	}
}

// pingStyles mapea cada tono a la paleta semántica de la TUI.
var pingStyles = map[pingTone]lipgloss.Style{
	toneArms:  lipgloss.NewStyle().Foreground(colorInfo).Bold(true),
	toneFace:  lipgloss.NewStyle().Foreground(colorText).Bold(true),
	toneOK:    styleOK,
	toneAlert: styleDanger,
	toneOff:   styleMuted,
}

// renderPingLine aplica el estilo de cada tramo de una línea.
func renderPingLine(segs []pingSeg) string {
	var b strings.Builder
	for _, seg := range segs {
		b.WriteString(pingStyles[seg.tone].Render(seg.text))
	}
	return b.String()
}

// renderPingFrame dibuja a Ping con color; sin color queda el mismo ASCII.
func renderPingFrame(mood pingMood, frame int) string {
	art := pingArtFrame(mood, frame)
	lines := make([]string, len(art))
	for i, segs := range art {
		lines[i] = renderPingLine(segs)
	}
	return strings.Join(lines, "\n")
}

func renderPing(mood pingMood) string {
	return renderPingFrame(mood, 0)
}

// pingCaption es la frase corta que acompaña a Ping.
func pingCaption(mood pingMood) string {
	switch mood {
	case pingScanning:
		return "Ping está revisando tus puertos…"
	case pingAlert:
		return "Ping encontró algo para actuar"
	case pingClean:
		return "Ping no ve nada expuesto"
	default:
		return "Ping está tranquilo"
	}
}
