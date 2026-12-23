package detect

import (
	"context"
	"testing"

	"github.com/fabian/skad/internal/progress"
)

func TestNativeLoadEmiteProgreso(t *testing.T) {
	var eventos []progress.Event
	ctx := progress.WithObserver(context.Background(), func(event progress.Event) {
		eventos = append(eventos, event)
	})
	native := NewNative(
		&OSVSource{Querier: &fakeOSVQuerier{}},
		&ArchSource{Fetcher: &fakeArchFetcher{data: readArchFixture(t)}},
	)
	queries := []Query{
		{Family: "debian", Ecosystem: "Debian:13", SourcePackage: "apache2", Version: "1", Product: "apache2"},
		{Family: "debian", Ecosystem: "Debian:13", SourcePackage: "cups", Version: "2", Product: "cups"},
		{Family: "arch", SourcePackage: "openssl", Version: "3", Product: "openssl"},
	}
	if _, err := native.Load(ctx, queries); err != nil {
		t.Fatalf("Load: %v", err)
	}

	var osvConsultas, osvFinal, archConsulta, archFinal int
	for _, event := range eventos {
		if event.Phase != progress.PhaseDetection {
			continue
		}
		switch {
		case event.Source == progress.SourceOSV && event.State == progress.StateConsulting:
			osvConsultas++
			if event.Total != 2 || event.Current < 1 || event.Current > 2 {
				t.Fatalf("avance OSV inválido: %+v", event)
			}
		case event.Source == progress.SourceOSV && event.State != progress.StateConsulting:
			osvFinal++
		case event.Source == progress.SourceArch && event.State == progress.StateConsulting:
			archConsulta++
		case event.Source == progress.SourceArch && event.State != progress.StateConsulting:
			archFinal++
		}
	}
	if osvConsultas != 2 || osvFinal != 1 {
		t.Fatalf("eventos OSV consultas/final = %d/%d: %+v", osvConsultas, osvFinal, eventos)
	}
	if archConsulta != 1 || archFinal != 1 {
		t.Fatalf("eventos Arch consultas/final = %d/%d: %+v", archConsulta, archFinal, eventos)
	}
}
