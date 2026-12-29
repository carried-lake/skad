package wlparity

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/watchlist"
)

type Resultado struct {
	Etiqueta string
	Aliases  []string
}

type Adaptador interface {
	PrepararOcupaciones(ocupaciones []watchlist.OcupacionActiva) error
	BorrarActivo(etiqueta string) error
	IntentarAlta(etiqueta string, aliases []string) (Resultado, error)
	ListarActivos() ([]watchlist.OcupacionActiva, error)
}

type Caso struct {
	Nombre        string
	Preparar      []watchlist.OcupacionActiva
	Borrar        []string
	Etiqueta      string
	Aliases       []string
	Esperado      *Resultado
	ErrorEsperado error
	Contiene      string
}

func Casos() []Caso {
	return []Caso{
		{
			Nombre:   "alta valida",
			Preparar: []watchlist.OcupacionActiva{{Etiqueta: "php", Aliases: []string{"php8"}}},
			Etiqueta: "  Apache   HTTP   Server  ",
			Aliases:  []string{"httpd", "apache2"},
			Esperado: &Resultado{Etiqueta: "apache http server", Aliases: []string{"apache2", "httpd"}},
		},
		{
			Nombre:        "etiqueta vacia",
			Etiqueta:      "   ",
			Aliases:       []string{"x"},
			ErrorEsperado: watchlist.ErrValidacion,
			Contiene:      "etiqueta",
		},
		{
			Nombre:        "etiqueta duplicada",
			Preparar:      []watchlist.OcupacionActiva{{Etiqueta: "php"}},
			Etiqueta:      "  PHP  ",
			ErrorEsperado: watchlist.ErrEtiquetaDuplicada,
			Contiene:      "php",
		},
		{
			Nombre:        "alias igual a etiqueta ajena",
			Preparar:      []watchlist.OcupacionActiva{{Etiqueta: "php8"}},
			Etiqueta:      "php",
			Aliases:       []string{"PHP8"},
			ErrorEsperado: watchlist.ErrValidacion,
			Contiene:      "php8",
		},
		{
			Nombre:        "alias igual a alias ajeno",
			Preparar:      []watchlist.OcupacionActiva{{Etiqueta: "apache http server", Aliases: []string{"apache2"}}},
			Etiqueta:      "php",
			Aliases:       []string{"APACHE2"},
			ErrorEsperado: watchlist.ErrValidacion,
			Contiene:      "apache2",
		},
		{
			Nombre:   "deduplicacion de aliases",
			Etiqueta: "PHP",
			Aliases:  []string{" PHP ", "PHP8", "php8", "", "php-fpm", "PHP-FPM"},
			Esperado: &Resultado{Etiqueta: "php", Aliases: []string{"php-fpm", "php8"}},
		},
		{
			Nombre:        "mas de veinte aliases",
			Etiqueta:      "php",
			Aliases:       aliasesDistintos(watchlist.MaxAliases + 1),
			ErrorEsperado: watchlist.ErrValidacion,
			Contiene:      "20",
		},
		{
			Nombre: "baja libera alias",
			Preparar: []watchlist.OcupacionActiva{
				{Etiqueta: "apache http server", Aliases: []string{"apache2"}},
				{Etiqueta: "php", Aliases: []string{"php8"}},
			},
			Borrar:   []string{"Apache HTTP Server"},
			Etiqueta: "nginx",
			Aliases:  []string{"apache2"},
			Esperado: &Resultado{Etiqueta: "nginx", Aliases: []string{"apache2"}},
		},
		{
			Nombre:   "normalizacion mayusculas y espacios",
			Etiqueta: "  PHP  ",
			Aliases:  []string{"PHP8", " php-fpm "},
			Esperado: &Resultado{Etiqueta: "php", Aliases: []string{"php-fpm", "php8"}},
		},
	}
}

func Ejecutar(t *testing.T, nuevo func(t *testing.T) Adaptador) {
	t.Helper()
	for _, caso := range Casos() {
		caso := caso
		t.Run(caso.Nombre, func(t *testing.T) {
			if err := verificarCaso(nuevo(t), caso); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func verificarCaso(adaptador Adaptador, caso Caso) error {
	if err := ejecutarCaso(adaptador, caso); err != nil {
		return fmt.Errorf("%T/%s: %w", adaptador, caso.Nombre, err)
	}
	return nil
}

func ejecutarCaso(adaptador Adaptador, caso Caso) error {
	if err := adaptador.PrepararOcupaciones(caso.Preparar); err != nil {
		return fmt.Errorf("preparar ocupaciones: %w", err)
	}
	for _, etiqueta := range caso.Borrar {
		if err := adaptador.BorrarActivo(etiqueta); err != nil {
			return fmt.Errorf("borrar %q: %w", etiqueta, err)
		}
	}

	resultado, err := adaptador.IntentarAlta(caso.Etiqueta, caso.Aliases)
	if caso.ErrorEsperado != nil {
		if !errors.Is(err, caso.ErrorEsperado) {
			return fmt.Errorf("err = %v, esperado %v", err, caso.ErrorEsperado)
		}
		if caso.Contiene != "" && !strings.Contains(err.Error(), caso.Contiene) {
			return fmt.Errorf("err = %q, esperado que contenga %q", err, caso.Contiene)
		}
	} else {
		if err != nil {
			return fmt.Errorf("intentar alta: %w", err)
		}
		if caso.Esperado == nil {
			return errors.New("caso exitoso sin resultado esperado")
		}
		if !resultadosIguales(resultado, *caso.Esperado) {
			return fmt.Errorf("resultado = %+v, esperado %+v", resultado, *caso.Esperado)
		}
	}

	activos, err := adaptador.ListarActivos()
	if err != nil {
		return fmt.Errorf("listar activos: %w", err)
	}
	esperados, err := activosEsperados(caso)
	if err != nil {
		return fmt.Errorf("calcular activos esperados: %w", err)
	}
	if !reflect.DeepEqual(canonicalizar(activos), esperados) {
		return fmt.Errorf("activos = %+v, esperado %+v", canonicalizar(activos), esperados)
	}
	return nil
}

func NuevoContrato() Adaptador {
	return &contrato{}
}

type contrato struct {
	activas []watchlist.OcupacionActiva
}

func (c *contrato) PrepararOcupaciones(ocupaciones []watchlist.OcupacionActiva) error {
	for _, ocupacion := range ocupaciones {
		etiqueta, aliases, err := watchlist.PrepararLocal(ocupacion.Etiqueta, ocupacion.Aliases)
		if err != nil {
			return err
		}
		c.activas = append(c.activas, watchlist.OcupacionActiva{Etiqueta: etiqueta, Aliases: aliases})
	}
	return nil
}

func (c *contrato) BorrarActivo(etiqueta string) error {
	objetivo := watchlist.Normalizar(etiqueta)
	salida := make([]watchlist.OcupacionActiva, 0, len(c.activas))
	encontrado := false
	for _, ocupacion := range c.activas {
		if watchlist.Normalizar(ocupacion.Etiqueta) == objetivo {
			encontrado = true
			continue
		}
		salida = append(salida, ocupacion)
	}
	if !encontrado {
		return fmt.Errorf("%w: %s", watchlist.ErrNoEncontrado, etiqueta)
	}
	c.activas = salida
	return nil
}

func (c *contrato) IntentarAlta(etiqueta string, aliases []string) (Resultado, error) {
	if err := watchlist.ValidarConflictos(c.activas, etiqueta, aliases); err != nil {
		return Resultado{}, err
	}
	label, preparados, err := watchlist.PrepararLocal(etiqueta, aliases)
	if err != nil {
		return Resultado{}, err
	}
	c.activas = append(c.activas, watchlist.OcupacionActiva{Etiqueta: label, Aliases: preparados})
	return Resultado{Etiqueta: label, Aliases: preparados}, nil
}

func (c *contrato) ListarActivos() ([]watchlist.OcupacionActiva, error) {
	return append([]watchlist.OcupacionActiva{}, c.activas...), nil
}

func activosEsperados(caso Caso) ([]watchlist.OcupacionActiva, error) {
	activas := make([]watchlist.OcupacionActiva, 0, len(caso.Preparar)+1)
	for _, ocupacion := range caso.Preparar {
		etiqueta, aliases, err := watchlist.PrepararLocal(ocupacion.Etiqueta, ocupacion.Aliases)
		if err != nil {
			return nil, err
		}
		activas = append(activas, watchlist.OcupacionActiva{Etiqueta: etiqueta, Aliases: aliases})
	}
	for _, etiqueta := range caso.Borrar {
		objetivo := watchlist.Normalizar(etiqueta)
		filtradas := make([]watchlist.OcupacionActiva, 0, len(activas))
		for _, ocupacion := range activas {
			if watchlist.Normalizar(ocupacion.Etiqueta) != objetivo {
				filtradas = append(filtradas, ocupacion)
			}
		}
		activas = filtradas
	}
	if caso.Esperado != nil {
		activas = append(activas, watchlist.OcupacionActiva{
			Etiqueta: caso.Esperado.Etiqueta,
			Aliases:  append([]string{}, caso.Esperado.Aliases...),
		})
	}
	return canonicalizar(activas), nil
}

func canonicalizar(ocupaciones []watchlist.OcupacionActiva) []watchlist.OcupacionActiva {
	salida := make([]watchlist.OcupacionActiva, 0, len(ocupaciones))
	for _, ocupacion := range ocupaciones {
		aliases := append([]string{}, ocupacion.Aliases...)
		sort.Strings(aliases)
		salida = append(salida, watchlist.OcupacionActiva{
			Etiqueta: watchlist.Normalizar(ocupacion.Etiqueta),
			Aliases:  aliases,
		})
	}
	sort.Slice(salida, func(i, j int) bool {
		return salida[i].Etiqueta < salida[j].Etiqueta
	})
	return salida
}

func resultadosIguales(a, b Resultado) bool {
	aliasesA := append([]string{}, a.Aliases...)
	aliasesB := append([]string{}, b.Aliases...)
	sort.Strings(aliasesA)
	sort.Strings(aliasesB)
	return watchlist.Normalizar(a.Etiqueta) == watchlist.Normalizar(b.Etiqueta) &&
		reflect.DeepEqual(aliasesA, aliasesB)
}

func aliasesDistintos(total int) []string {
	aliases := make([]string, total)
	for i := range aliases {
		aliases[i] = fmt.Sprintf("alias%d", i)
	}
	return aliases
}
