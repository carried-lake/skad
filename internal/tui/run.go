package tui

import (
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
)

// Run arranca el programa interactivo. El caller conserva el Model para poder
// cerrar el bundle al terminar. Con NoColor se fuerza el perfil ASCII, que
// conserva texto, negritas y estructura pero elimina los colores.
func Run(model Model, opts ...tea.ProgramOption) error {
	if model.opts.NoColor {
		opts = append(opts, tea.WithColorProfile(colorprofile.ASCII))
	}
	program := tea.NewProgram(model, opts...)
	if model.res != nil {
		model.res.setProgram(program)
	}
	_, err := program.Run()
	return err
}
