package watchlist

import (
	"fmt"
	"strings"
	"time"
)

// LocalItem es un ítem de la watchlist de la TUI, sin vendor/product.
type LocalItem struct {
	ID        int64     `json:"id"`
	Label     string    `json:"label"`
	Aliases   []string  `json:"aliases,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// PrepararLocal normaliza la etiqueta y los aliases de la watchlist local.
func PrepararLocal(label string, aliases []string) (string, []string, error) {
	label = Normalizar(label)
	if label == "" {
		return "", nil, fmt.Errorf("%w: la etiqueta no puede estar vacía", ErrValidacion)
	}
	salida, err := prepararAliases(strings.Join(aliases, ","), label)
	if err != nil {
		return "", nil, err
	}
	return label, salida, nil
}

// CoincideProducto indica si la etiqueta o un alias del ítem es el producto.
func CoincideProducto(item LocalItem, producto string) bool {
	producto = Normalizar(producto)
	if producto == "" {
		return false
	}
	if Normalizar(item.Label) == producto {
		return true
	}
	for _, alias := range item.Aliases {
		if Normalizar(alias) == producto {
			return true
		}
	}
	return false
}
