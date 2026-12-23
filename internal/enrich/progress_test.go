package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/fabian/skad/internal/progress"
)

func TestEnrichEmiteProgresoDeFuentes(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	payloads := map[string][]byte{
		"kev":  mustRead(t, demoPath(t, "kev.json")),
		"epss": mustRead(t, demoPath(t, "epss.csv")),
	}
	cache := newFakeCache()
	downloader := &fakeDownloader{payloads: payloads}
	var eventos []progress.Event
	ctx := progress.WithObserver(context.Background(), func(event progress.Event) {
		eventos = append(eventos, event)
	})

	if _, err := newNetworkEnricher(cache, downloader, t0).Load(ctx, []string{"CVE-2024-38475"}); err != nil {
		t.Fatalf("Load: %v", err)
	}
	estados := make(map[string]map[string]bool)
	for _, event := range eventos {
		if event.Phase != progress.PhaseEnrichment {
			continue
		}
		if estados[event.Source] == nil {
			estados[event.Source] = make(map[string]bool)
		}
		estados[event.Source][event.State] = true
	}
	for _, source := range []string{SourceKEV, SourceEPSS} {
		if !estados[source][progress.StateConsulting] || !estados[source][progress.StateOK] {
			t.Fatalf("eventos de %s = %+v", source, eventos)
		}
	}

	eventos = nil
	if _, err := newNetworkEnricher(cache, downloader, t0.Add(time.Hour)).Load(ctx, []string{"CVE-2024-38475"}); err != nil {
		t.Fatalf("Load caché: %v", err)
	}
	for _, source := range []string{SourceKEV, SourceEPSS} {
		vioCache := false
		for _, event := range eventos {
			if event.Source == source && event.State == progress.StateCache {
				vioCache = true
			}
		}
		if !vioCache {
			t.Fatalf("sin evento cache para %s: %+v", source, eventos)
		}
	}

	eventos = nil
	if _, err := newNetworkEnricher(newFakeCache(), &fakeDownloader{fail: true}, t0).
		Load(ctx, []string{"CVE-2024-38475"}); err == nil {
		t.Fatal("esperaba error sin red y sin caché")
	}
	for _, source := range []string{SourceKEV, SourceEPSS} {
		vioError := false
		for _, event := range eventos {
			if event.Source == source && event.State == progress.StateError {
				vioError = true
			}
		}
		if !vioError {
			t.Fatalf("sin evento error para %s: %+v", source, eventos)
		}
	}
}
