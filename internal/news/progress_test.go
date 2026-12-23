package news

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/fabian/skad/internal/progress"
	"github.com/fabian/skad/internal/store"
)

func TestNewsEmiteProgresoCSIRT(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	downloader := &fakeDownloader{get: func(int) ([]byte, error) {
		return alertDoc("AVC26-00001"), nil
	}}
	var eventos []progress.Event
	ctx := progress.WithObserver(context.Background(), func(event progress.Event) {
		eventos = append(eventos, event)
	})
	if _, err := New(Options{Downloader: downloader, Cache: &fakeCache{}, Now: func() time.Time { return now }}).
		Load(ctx, []string{"CVE-2026-00001"}); err != nil {
		t.Fatalf("Load: %v", err)
	}
	vioConsulta, vioOK := false, false
	for _, event := range eventos {
		if event.Phase != progress.PhaseNews || event.Source != progress.SourceCSIRT {
			continue
		}
		if event.State == progress.StateConsulting {
			vioConsulta = true
		}
		if event.State == progress.StateOK {
			vioOK = true
		}
	}
	if !vioConsulta || !vioOK {
		t.Fatalf("eventos CSIRT = %+v", eventos)
	}

	eventos = nil
	cache := &fakeCache{entries: map[string]store.Cache{
		store.CacheCSIRT: {Name: store.CacheCSIRT, UpdatedAt: now.Add(-time.Hour), Payload: alertDoc("AVC26-00001")},
	}}
	if _, err := New(Options{Cache: cache, Downloader: &fakeDownloader{}, Now: func() time.Time { return now }}).
		Load(ctx, []string{"CVE-2026-00001"}); err != nil {
		t.Fatalf("Load caché: %v", err)
	}
	vioCache := false
	for _, event := range eventos {
		if event.Source == progress.SourceCSIRT && event.State == progress.StateCache {
			vioCache = true
		}
	}
	if !vioCache {
		t.Fatalf("sin evento cache CSIRT: %+v", eventos)
	}

	eventos = nil
	if _, err := New(Options{Downloader: &fakeDownloader{err: fmt.Errorf("sin red")}, Cache: &fakeCache{}}).
		Load(ctx, []string{"CVE-2026-00001"}); err != nil {
		t.Fatalf("sin red devuelve resultado degradado: %v", err)
	}
	vioError := false
	for _, event := range eventos {
		if event.Source == progress.SourceCSIRT && event.State == progress.StateError {
			vioError = true
		}
	}
	if !vioError {
		t.Fatalf("sin evento error CSIRT: %+v", eventos)
	}
}
