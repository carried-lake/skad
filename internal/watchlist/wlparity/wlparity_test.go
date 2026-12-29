package wlparity

import (
	"strings"
	"testing"

	"github.com/fabian/skad/internal/watchlist"
)

func TestContratoParidad(t *testing.T) {
	Ejecutar(t, func(*testing.T) Adaptador {
		return NuevoContrato()
	})
}

type contratoDivergente struct {
	*contrato
}

func (c *contratoDivergente) IntentarAlta(etiqueta string, aliases []string) (Resultado, error) {
	label, preparados, err := watchlist.PrepararLocal(etiqueta, aliases)
	if err != nil {
		return Resultado{}, err
	}
	c.activas = append(c.activas, watchlist.OcupacionActiva{Etiqueta: label, Aliases: preparados})
	return Resultado{Etiqueta: label, Aliases: preparados}, nil
}

func TestParidadFallaConAdaptadorDivergente(t *testing.T) {
	var caso Caso
	for _, candidato := range Casos() {
		if candidato.Nombre == "alias igual a alias ajeno" {
			caso = candidato
			break
		}
	}
	if caso.Nombre == "" {
		t.Fatal("no se encontró el caso de conflicto de alias")
	}

	err := verificarCaso(&contratoDivergente{contrato: &contrato{}}, caso)
	if err == nil {
		t.Fatal("la matriz debía fallar con un adaptador divergente")
	}
	for _, needle := range []string{"contratoDivergente", caso.Nombre} {
		if !strings.Contains(err.Error(), needle) {
			t.Fatalf("err = %q, esperado que indique %q", err, needle)
		}
	}
}
