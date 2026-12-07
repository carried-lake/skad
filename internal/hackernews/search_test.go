package hackernews

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/time/rate"
)

func searchClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &Client{
		httpClient: srv.Client(),
		limiter:    rate.NewLimiter(rate.Inf, 1),
		searchURL:  srv.URL,
	}
}

func TestSearchStoriesNormalizaHistoria(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("query"); got != "CVE-2026-1234" {
			t.Errorf("query = %q", got)
		}
		if got := r.URL.Query().Get("tags"); got != "story" {
			t.Errorf("tags = %q", got)
		}
		fmt.Fprint(w, `{"hits":[{
			"objectID":"42",
			"title":"CVE-2026-1234 &amp; Apache",
			"url":"https://example.com/aviso?x=1&amp;y=2",
			"points":120,
			"num_comments":30,
			"created_at":"2026-12-02T10:00:00Z"
		}]}`)
	})

	stories, err := client.SearchStories(context.Background(), "cve-2026-1234")
	if err != nil {
		t.Fatalf("SearchStories: %v", err)
	}
	if len(stories) != 1 {
		t.Fatalf("historias = %d, quiero 1", len(stories))
	}
	got := stories[0]
	if got.Title != "CVE-2026-1234 & Apache" {
		t.Fatalf("título = %q", got.Title)
	}
	if got.URL != "https://example.com/aviso?x=1&y=2" {
		t.Fatalf("url = %q", got.URL)
	}
	if got.Points != 120 || got.Comments != 30 {
		t.Fatalf("métricas = %d/%d", got.Points, got.Comments)
	}
	if got.Date != "2026-12-02" {
		t.Fatalf("fecha = %q", got.Date)
	}
	if got.Domain != "example.com" {
		t.Fatalf("dominio = %q", got.Domain)
	}
}

func TestSearchStoriesDescartaOtroCVE(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"hits":[
			{"objectID":"1","title":"Detalles de CVE-2025-9999","url":"https://example.com/otro","points":10},
			{"objectID":"2","title":"Análisis de CVE-2026-1234","url":"https://example.com/propio","points":5}
		]}`)
	})

	stories, err := client.SearchStories(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("SearchStories: %v", err)
	}
	if len(stories) != 1 || stories[0].Title != "Análisis de CVE-2026-1234" {
		t.Fatalf("historias = %+v, quiero solo la del CVE pedido", stories)
	}
}

func TestSearchStoriesDescartaIdentificadorPrefijo(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"hits":[
			{"objectID":"1","title":"CVE-2026-12345 no es el mismo","url":"https://example.com/largo","points":10},
			{"objectID":"2","title":"CVE-2026-1234 sí","url":"https://example.com/propio","points":5}
		]}`)
	})

	stories, err := client.SearchStories(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("SearchStories: %v", err)
	}
	if len(stories) != 1 || stories[0].Title != "CVE-2026-1234 sí" {
		t.Fatalf("historias = %+v, quiero descartar el id más largo", stories)
	}
}

func TestSearchStoriesSinTitulo(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"hits":[
			{"objectID":"1","title":"","url":"https://example.com/CVE-2026-1234"}
		]}`)
	})

	stories, err := client.SearchStories(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("SearchStories: %v", err)
	}
	if len(stories) != 0 {
		t.Fatalf("historias = %+v, quiero descartar las sin título", stories)
	}
}

func TestSearchStoriesOrdenayLimita(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"hits":[
			{"objectID":"1","title":"CVE-2026-1234 diez","points":10,"created_at":"2026-03-01T00:00:00Z"},
			{"objectID":"2","title":"CVE-2026-1234 viejo","points":50,"created_at":"2026-01-01T00:00:00Z"},
			{"objectID":"3","title":"CVE-2026-1234 nuevo","points":50,"created_at":"2026-02-01T00:00:00Z"},
			{"objectID":"4","title":"CVE-2026-1234 cinco","points":5,"created_at":"2026-04-01T00:00:00Z"}
		]}`)
	})

	stories, err := client.SearchStories(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("SearchStories: %v", err)
	}
	if len(stories) != 3 {
		t.Fatalf("historias = %d, quiero 3", len(stories))
	}
	want := []string{"CVE-2026-1234 nuevo", "CVE-2026-1234 viejo", "CVE-2026-1234 diez"}
	for i, title := range want {
		if stories[i].Title != title {
			t.Fatalf("orden = %+v, quiero %v", stories, want)
		}
	}
}

func TestSearchStoriesURLVacia(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"hits":[
			{"objectID":"42","title":"Autopost de CVE-2026-1234","url":"","points":1}
		]}`)
	})

	stories, err := client.SearchStories(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("SearchStories: %v", err)
	}
	if len(stories) != 1 {
		t.Fatalf("historias = %d, quiero 1", len(stories))
	}
	if stories[0].URL != "https://news.ycombinator.com/item?id=42" {
		t.Fatalf("url = %q", stories[0].URL)
	}
	if stories[0].Domain != "news.ycombinator.com" {
		t.Fatalf("dominio = %q", stories[0].Domain)
	}
}
