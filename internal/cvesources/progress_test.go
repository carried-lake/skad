package cvesources

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/fabian/skad/internal/progress"
)

func TestResolveManyEmiteProgresoDeMetadatos(t *testing.T) {
	first := &fakeSource{name: SourceCIRCL, err: fmt.Errorf("%w: 500", ErrUnavailable)}
	second := &fakeSource{name: SourceEUVD, rec: completeRecord("CVE-2026-1111")}
	chain := NewChain(Options{Sources: []Source{first, second}})

	var mu sync.Mutex
	var eventos []progress.Event
	ctx := progress.WithObserver(context.Background(), func(event progress.Event) {
		mu.Lock()
		eventos = append(eventos, event)
		mu.Unlock()
	})
	records, _, _ := chain.ResolveMany(ctx, []string{"CVE-2026-1111", "CVE-2026-1111"}, 1)
	if _, ok := records["CVE-2026-1111"]; !ok {
		t.Fatalf("no resolvió la CVE: %+v", records)
	}

	mu.Lock()
	defer mu.Unlock()
	vioInicio, vioCIRCL, vioEUVD := false, false, false
	for _, event := range eventos {
		if event.Phase != progress.PhaseMetadata {
			continue
		}
		if event.State == progress.StateConsulting && event.Total == 1 {
			vioInicio = true
		}
		if event.Source == SourceCIRCL && event.State == progress.StateError {
			vioCIRCL = true
		}
		if event.Source == SourceEUVD && event.State == progress.StateOK && event.Current == 1 {
			vioEUVD = true
		}
	}
	if !vioInicio || !vioCIRCL || !vioEUVD {
		t.Fatalf("eventos metadatos incompletos: inicio=%v circl=%v euvd=%v: %+v",
			vioInicio, vioCIRCL, vioEUVD, eventos)
	}
}
