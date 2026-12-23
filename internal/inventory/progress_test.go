package inventory

import (
	"context"
	"testing"

	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/progress"
)

func TestLoadWindowsEmiteMSRC(t *testing.T) {
	opts := Options{
		Fixtures:           true,
		Distro:             "windows",
		WindowsFixturePath: demoPath(t, "windows-fixtures.json"),
		MSRCFixturePath:    demoPath(t, "msrc-fixtures.json"),
	}
	var eventos []progress.Event
	opts.OnProgress = func(event progress.Event) {
		eventos = append(eventos, event)
	}
	bundle, err := Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load Windows: %v", err)
	}
	defer bundle.Close()

	vioConsulta, vioFin := false, false
	for _, event := range eventos {
		if event.Phase != progress.PhaseDetection || event.Source != progress.SourceMSRC {
			continue
		}
		if event.State == progress.StateConsulting {
			vioConsulta = true
		}
		if event.State == progress.StateOK {
			vioFin = true
		}
	}
	if !vioConsulta || !vioFin {
		t.Fatalf("eventos MSRC = %+v", eventos)
	}
}

func TestLoadEmiteFasesLocales(t *testing.T) {
	opts := fixtureOptions(t)
	opts.Exposure = &exposure.Options{}
	var eventos []progress.Event
	opts.OnProgress = func(event progress.Event) {
		eventos = append(eventos, event)
	}
	bundle, err := Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	fases := make(map[string]bool)
	for _, event := range eventos {
		fases[event.Phase] = true
	}
	for _, fase := range []string{progress.PhaseDiscovery, progress.PhaseExposure, progress.PhasePriority} {
		if !fases[fase] {
			t.Fatalf("falta fase %s en eventos: %+v", fase, eventos)
		}
	}
	if bundle.Inventory.Totals.Mapped == 0 {
		t.Fatalf("el escaneo cambió su resultado: %+v", bundle.Inventory.Totals)
	}
}
