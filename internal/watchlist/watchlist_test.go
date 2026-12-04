package watchlist

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestNormalizar(t *testing.T) {
	cases := []struct{ in, want string }{
		{"  Apache   HTTP   Server  ", "apache http server"},
		{"PHP", "php"},
		{"\tphp\n8 ", "php 8"},
		{"", ""},
		{"   ", ""},
	}
	for _, c := range cases {
		if got := Normalizar(c.in); got != c.want {
			t.Errorf("Normalizar(%q) = %q, esperado %q", c.in, got, c.want)
		}
	}
}

func TestPrepararAliases(t *testing.T) {
	got, err := PrepararAliases(" php8, PHP8, , php-fpm ")
	if err != nil {
		t.Fatalf("PrepararAliases: %v", err)
	}
	want := []string{"php-fpm", "php8"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("aliases = %v, esperado %v", got, want)
	}

	vacios, err := PrepararAliases(" , , ")
	if err != nil || len(vacios) != 0 {
		t.Fatalf("aliases vacíos = %v, %v; esperado vacío sin error", vacios, err)
	}

	muchos := make([]string, MaxAliases+1)
	for i := range muchos {
		muchos[i] = fmt.Sprintf("alias%d", i)
	}
	if _, err := PrepararAliases(strings.Join(muchos, ",")); !errors.Is(err, ErrValidacion) {
		t.Fatalf("21 aliases = %v, esperado ErrValidacion", err)
	}
}

func TestDerivarModo(t *testing.T) {
	cases := []struct {
		nombre  string
		vendor  string
		product string
		aliases []string
		want    string
		falla   bool
	}{
		{"exacto", "php", "php", nil, ModoExact, false},
		{"solo vendor", "apache", "", nil, ModoVendor, false},
		{"solo aliases", "", "", []string{"php8"}, ModoAlias, false},
		{"sin datos", "", "", nil, "", true},
		{"product sin vendor", "", "php", []string{"php8"}, "", true},
	}
	for _, c := range cases {
		t.Run(c.nombre, func(t *testing.T) {
			got, err := DerivarModo(c.vendor, c.product, c.aliases)
			if c.falla {
				if !errors.Is(err, ErrValidacion) {
					t.Fatalf("err = %v, esperado ErrValidacion", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("DerivarModo: %v", err)
			}
			if got != c.want {
				t.Fatalf("modo = %q, esperado %q", got, c.want)
			}
		})
	}
}

func TestCoincideExact(t *testing.T) {
	item := Item{Label: "php", Vendor: "php", Product: "php", Mode: ModoExact}
	match, ok := Coincide(item, "php", "php")
	if !ok {
		t.Fatal("esperado match exact")
	}
	if match.Mode != ModoExact || match.Label != "php" || match.Vendor != "php" || match.Product != "php" {
		t.Fatalf("match = %+v", match)
	}
	if _, ok := Coincide(item, "php", "php-fpm"); ok {
		t.Fatal("un ítem exact no debe matchear otro product")
	}
}

func TestCoincideVendor(t *testing.T) {
	item := Item{Label: "apache", Vendor: "apache", Mode: ModoVendor}
	match, ok := Coincide(item, "apache", "http_server")
	if !ok || match.Mode != ModoVendor {
		t.Fatalf("match = %+v, ok = %v", match, ok)
	}
	if _, ok := Coincide(item, "nginx", "nginx"); ok {
		t.Fatal("otro vendor no debe matchear")
	}
}

func TestCoincideAlias(t *testing.T) {
	item := Item{Label: "php", Mode: ModoAlias, Aliases: []string{"php8", "php-fpm"}}
	match, ok := Coincide(item, "php", "php-fpm")
	if !ok {
		t.Fatal("esperado match por alias")
	}
	if match.Mode != ModoAlias || match.Alias != "php-fpm" {
		t.Fatalf("match = %+v", match)
	}
}

func TestCoincideAliasDeItemExacto(t *testing.T) {
	item := Item{Label: "apache", Vendor: "apache", Product: "http_server", Mode: ModoExact, Aliases: []string{"httpd"}}
	match, ok := Coincide(item, "apache", "httpd")
	if !ok || match.Mode != ModoAlias || match.Alias != "httpd" {
		t.Fatalf("match = %+v, ok = %v; esperado alias httpd", match, ok)
	}
}

func TestCoincideIgnoraMayusculasYEspacios(t *testing.T) {
	item := Item{Label: " PHP ", Vendor: " PHP ", Product: "PHP", Mode: ModoExact, Aliases: []string{" PHP8 "}}
	match, ok := Coincide(item, " PHP ", "php")
	if !ok || match.Mode != ModoExact {
		t.Fatalf("match = %+v, ok = %v", match, ok)
	}
	match, ok = Coincide(item, "PHP", " PHP8 ")
	if !ok || match.Mode != ModoAlias || match.Alias != "php8" {
		t.Fatalf("alias = %+v, ok = %v", match, ok)
	}
}

func TestOrdenarMatches(t *testing.T) {
	entrada := []Match{
		{Label: "apache", Mode: ModoAlias, Vendor: "apache", Product: "httpd", Alias: "httpd"},
		{Label: "php", Mode: ModoExact, Vendor: "php", Product: "php"},
		{Label: "apache", Mode: ModoAlias, Vendor: "apache", Product: "httpd", Alias: "httpd"},
		{Label: "apache", Mode: ModoVendor, Vendor: "apache", Product: "http_server"},
	}
	got := OrdenarMatches(entrada)
	if len(got) != 3 {
		t.Fatalf("matches = %d, esperado 3 sin duplicados", len(got))
	}
	modos := []string{got[0].Mode, got[1].Mode, got[2].Mode}
	want := []string{ModoExact, ModoVendor, ModoAlias}
	if fmt.Sprint(modos) != fmt.Sprint(want) {
		t.Fatalf("orden = %v, esperado %v", modos, want)
	}
}

func TestEtiquetas(t *testing.T) {
	got := Etiquetas([]Match{
		{Label: "php"},
		{Label: "apache"},
		{Label: "php"},
	})
	if fmt.Sprint(got) != fmt.Sprint([]string{"apache", "php"}) {
		t.Fatalf("etiquetas = %v", got)
	}
}

func TestPrepararItem(t *testing.T) {
	item, err := PrepararItem(ItemInput{
		Label: "  Apache   HTTP Server ", Vendor: " Apache ", Product: "HTTP_Server",
		Aliases: " httpd, Apache2 ",
	})
	if err != nil {
		t.Fatalf("PrepararItem: %v", err)
	}
	if item.Label != "apache http server" || item.Vendor != "apache" ||
		item.Product != "http_server" || item.Mode != ModoExact ||
		fmt.Sprint(item.Aliases) != fmt.Sprint([]string{"apache2", "httpd"}) {
		t.Fatalf("item = %+v", item)
	}

	if _, err := PrepararItem(ItemInput{Label: "  "}); !errors.Is(err, ErrValidacion) {
		t.Fatalf("etiqueta vacía = %v, esperado ErrValidacion", err)
	}
}
