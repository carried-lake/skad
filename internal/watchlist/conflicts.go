package watchlist

import (
	"fmt"
	"strings"
)

type OcupacionActiva struct {
	Etiqueta string
	Aliases  []string
}

func ValidarConflictos(ocupaciones []OcupacionActiva, etiqueta string, aliases []string) error {
	etiqueta = Normalizar(etiqueta)
	if etiqueta == "" {
		return fmt.Errorf("%w: la etiqueta no puede estar vacía", ErrValidacion)
	}
	candidatos := make([]string, 0, len(aliases))
	for _, raw := range aliases {
		alias := Normalizar(raw)
		if alias == "" || alias == etiqueta {
			continue
		}
		candidatos = append(candidatos, alias)
	}
	preparados, err := PrepararAliases(strings.Join(candidatos, ","))
	if err != nil {
		return err
	}

	etiquetasOcupadas := make(map[string]bool, len(ocupaciones))
	aliasesOcupados := make(map[string]bool)
	for _, ocupacion := range ocupaciones {
		ocupada := Normalizar(ocupacion.Etiqueta)
		if ocupada == "" {
			continue
		}
		etiquetasOcupadas[ocupada] = true
		for _, raw := range ocupacion.Aliases {
			if alias := Normalizar(raw); alias != "" {
				aliasesOcupados[alias] = true
			}
		}
	}

	if etiquetasOcupadas[etiqueta] {
		return fmt.Errorf("%w: %q", ErrEtiquetaDuplicada, etiqueta)
	}
	if aliasesOcupados[etiqueta] {
		return fmt.Errorf("%w: la etiqueta %q ya es un alias de otro ítem", ErrValidacion, etiqueta)
	}
	for _, alias := range preparados {
		if etiquetasOcupadas[alias] {
			return fmt.Errorf("%w: el alias %q ya es una etiqueta", ErrValidacion, alias)
		}
		if aliasesOcupados[alias] {
			return fmt.Errorf("%w: el alias %q ya pertenece a otro ítem", ErrValidacion, alias)
		}
	}
	return nil
}
