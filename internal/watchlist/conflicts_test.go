package watchlist

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestValidarConflictos(t *testing.T) {
	cases := []struct {
		nombre        string
		ocupaciones   []OcupacionActiva
		etiqueta      string
		aliases       []string
		errorEsperado error
		contiene      string
	}{
		{
			nombre:        "alta valida",
			ocupaciones:   []OcupacionActiva{{Etiqueta: "php", Aliases: []string{"php8"}}},
			etiqueta:      "  Apache   HTTP Server ",
			aliases:       []string{"httpd", "apache2"},
			errorEsperado: nil,
		},
		{
			nombre:        "alias igual a etiqueta ajena",
			ocupaciones:   []OcupacionActiva{{Etiqueta: "php"}},
			etiqueta:      "apache",
			aliases:       []string{" PHP "},
			errorEsperado: ErrValidacion,
			contiene:      "php",
		},
		{
			nombre:        "alias igual a alias ajeno",
			ocupaciones:   []OcupacionActiva{{Etiqueta: "apache", Aliases: []string{" Apache2 "}}},
			etiqueta:      "php",
			aliases:       []string{"APACHE2"},
			errorEsperado: ErrValidacion,
			contiene:      "apache2",
		},
		{
			nombre:        "alias propio deduplicado",
			ocupaciones:   nil,
			etiqueta:      " PHP ",
			aliases:       []string{" php ", "PHP8", "php8", " "},
			errorEsperado: nil,
		},
		{
			nombre:        "etiqueta duplicada normalizada",
			ocupaciones:   []OcupacionActiva{{Etiqueta: "PHP"}},
			etiqueta:      "  php  ",
			aliases:       nil,
			errorEsperado: ErrEtiquetaDuplicada,
			contiene:      "php",
		},
		{
			nombre:        "etiqueta vacia",
			ocupaciones:   nil,
			etiqueta:      "   ",
			aliases:       []string{"php8"},
			errorEsperado: ErrValidacion,
			contiene:      "etiqueta",
		},
		{
			nombre:        "mas de veinte aliases",
			ocupaciones:   nil,
			etiqueta:      "php",
			aliases:       manyAliases(MaxAliases + 1),
			errorEsperado: ErrValidacion,
			contiene:      "20",
		},
		{
			nombre:        "ocupacion sin item activo se ignora",
			ocupaciones:   []OcupacionActiva{{}},
			etiqueta:      "php",
			aliases:       []string{"php8"},
			errorEsperado: nil,
		},
	}

	for _, c := range cases {
		t.Run(c.nombre, func(t *testing.T) {
			err := ValidarConflictos(c.ocupaciones, c.etiqueta, c.aliases)
			if c.errorEsperado == nil {
				if err != nil {
					t.Fatalf("ValidarConflictos: %v", err)
				}
				return
			}
			if !errors.Is(err, c.errorEsperado) {
				t.Fatalf("err = %v, esperado %v", err, c.errorEsperado)
			}
			if c.contiene != "" && !strings.Contains(err.Error(), c.contiene) {
				t.Fatalf("err = %q, esperado que contenga %q", err, c.contiene)
			}
		})
	}
}

func TestPrepararLocalNormalizaAliases(t *testing.T) {
	label, aliases, err := PrepararLocal("  PHP  ", []string{" php ", "PHP8", "php8", " "})
	if err != nil {
		t.Fatalf("PrepararLocal: %v", err)
	}
	if label != "php" {
		t.Fatalf("label = %q, esperado php", label)
	}
	if want := []string{"php8"}; !reflect.DeepEqual(aliases, want) {
		t.Fatalf("aliases = %#v, esperado %#v", aliases, want)
	}
}

func TestAliasIgualAOtraEtiquetaRechazado(t *testing.T) {
	ocupaciones := []OcupacionActiva{{Etiqueta: "php8"}}
	err := ValidarConflictos(ocupaciones, "php", []string{"PHP8"})
	if !errors.Is(err, ErrValidacion) {
		t.Fatalf("err = %v, esperado ErrValidacion", err)
	}
	if !strings.Contains(err.Error(), "php8") {
		t.Fatalf("err = %q, esperado que nombre la etiqueta en conflicto", err)
	}
}

func TestAliasIgualAOtroAliasActivoRechazado(t *testing.T) {
	ocupaciones := []OcupacionActiva{{Etiqueta: "apache", Aliases: []string{"apache2"}}}
	err := ValidarConflictos(ocupaciones, "php", []string{"apache2"})
	if !errors.Is(err, ErrValidacion) {
		t.Fatalf("err = %v, esperado ErrValidacion", err)
	}
	if !strings.Contains(err.Error(), "apache2") {
		t.Fatalf("err = %q, esperado que nombre el alias", err)
	}
}

func TestAliasPropioDeduplicado(t *testing.T) {
	label, aliases, err := PrepararLocal("PHP", []string{"PHP", "PHP8", "php8", ""})
	if err != nil {
		t.Fatalf("PrepararLocal: %v", err)
	}
	if label != "php" {
		t.Fatalf("label = %q, esperado php", label)
	}
	if want := []string{"php8"}; !reflect.DeepEqual(aliases, want) {
		t.Fatalf("aliases = %#v, esperado %#v", aliases, want)
	}
}

func TestAliasLiberadoTrasBajaLogica(t *testing.T) {
	activas := []OcupacionActiva{
		{Etiqueta: "apache", Aliases: []string{"apache2"}},
		{Etiqueta: "php", Aliases: []string{"php8"}},
	}
	if err := ValidarConflictos(activas, "nginx", []string{"apache2"}); !errors.Is(err, ErrValidacion) {
		t.Fatalf("alias activo = %v, esperado ErrValidacion", err)
	}

	sinBaja := []OcupacionActiva{
		{Etiqueta: "php", Aliases: []string{"php8"}},
	}
	if err := ValidarConflictos(sinBaja, "nginx", []string{"apache2"}); err != nil {
		t.Fatalf("alias liberado tras baja: %v", err)
	}
}

func manyAliases(total int) []string {
	aliases := make([]string, total)
	for i := range aliases {
		aliases[i] = fmt.Sprintf("alias%d", i)
	}
	return aliases
}
