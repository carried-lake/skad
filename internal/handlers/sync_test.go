package handlers

import (
	"context"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/hackernews"
)

type fakeSource struct {
	ids    []int
	item   *hackernews.Item
	itemFn func(id int) *hackernews.Item
	err    error
}

func (f *fakeSource) GetIDs(ctx context.Context, categoria string) ([]int, error) {
	return f.ids, nil
}

func (f *fakeSource) GetItem(ctx context.Context, id int) (*hackernews.Item, error) {
	if f.itemFn != nil {
		return f.itemFn(id), f.err
	}
	return f.item, f.err
}

func TestMapper(t *testing.T) {
	item := &hackernews.Item{
		ID:    123,
		Type:  "story",
		Title: "Titulo",
		URL:   "https://example.com",
		Text:  "contenido",
		By:    "autor",
		Score: 42,
		Time:  1700000000,
	}

	n := mapper(item, "top")

	if n.HnID != 123 {
		t.Fatalf("HnID = %d, esperado 123", n.HnID)
	}
	if n.Titulo != "Titulo" || n.URL != "https://example.com" {
		t.Fatalf("campos básicos incorrectos: %+v", n)
	}
	if n.Fuente != "Hacker News" {
		t.Fatalf("Fuente = %q, esperado Hacker News", n.Fuente)
	}
	if len(n.Categorias) != 1 || n.Categorias[0] != "top" {
		t.Fatalf("Categorias = %v, esperado [top]", n.Categorias)
	}
	want := time.Unix(1700000000, 0).UTC()
	if n.FechaPublicacion == nil || !n.FechaPublicacion.Equal(want) {
		t.Fatalf("FechaPublicacion = %v, esperado %v", n.FechaPublicacion, want)
	}
}

func TestMapperURLFallback(t *testing.T) {
	item := &hackernews.Item{ID: 7, Type: "story", Title: "Sin URL"}
	n := mapper(item, "new")

	want := "https://news.ycombinator.com/item?id=7"
	if n.URL != want {
		t.Fatalf("URL = %q, esperado %q", n.URL, want)
	}
}

func TestSyncCategoriaIgnoraNoStories(t *testing.T) {
	h := &SyncHandler{
		Client: &fakeSource{
			ids: []int{1, 2, 3},
			itemFn: func(id int) *hackernews.Item {
				return &hackernews.Item{ID: id, Type: "comment"}
			},
		},
		MaxItems: 10,
	}

	res := h.syncCategoria(context.Background(), "top")

	if res.Sincronizadas != 0 || res.Fallidas != 0 {
		t.Fatalf("esperado 0/0, obtenido %d/%d", res.Sincronizadas, res.Fallidas)
	}
}

func TestSyncCategoriaCuentaFallidas(t *testing.T) {
	h := &SyncHandler{
		Client: &fakeSource{
			ids: []int{1, 2},
			err: context.DeadlineExceeded,
		},
		MaxItems: 10,
	}

	res := h.syncCategoria(context.Background(), "top")

	if res.Sincronizadas != 0 || res.Fallidas != 2 {
		t.Fatalf("esperado 0/2, obtenido %d/%d", res.Sincronizadas, res.Fallidas)
	}
	if len(res.Errores) != 2 {
		t.Fatalf("esperado 2 errores, obtenido %d", len(res.Errores))
	}
}
