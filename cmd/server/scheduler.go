package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/fabian/skad/internal/cvesync"
	"github.com/fabian/skad/internal/handlers"
)

// schedulerGroup agrupa los schedulers para poder drenarlos antes de cerrar
// el pool. start no bloquea: lanza una goroutine por scheduler.
type schedulerGroup struct {
	wg sync.WaitGroup
}

// start lanza un scheduler que deja de disparar nuevos syncs cuando tickCtx se
// cancela. Los syncs en curso reciben runCtx, que solo se cancela si el
// drenaje agota su timeout.
func (g *schedulerGroup) start(tickCtx, runCtx context.Context, name, interval string, run func(context.Context) (int, error)) {
	if interval == "" {
		return
	}

	d, err := time.ParseDuration(interval)
	if err != nil {
		slog.Error("Intervalo inválido", "scheduler", name, "intervalo", interval, "error", err)
		return
	}

	g.wg.Add(1)
	go func() {
		defer g.wg.Done()

		ticker := time.NewTicker(d)
		defer ticker.Stop()

		slog.Info("Sincronización programada", "scheduler", name, "intervalo", d)
		for {
			select {
			case <-tickCtx.Done():
				return
			case <-ticker.C:
				// Evita disparar un sync si el tick y la cancelación
				// llegaron a la vez durante el drenaje.
				if tickCtx.Err() != nil {
					return
				}
				n, err := run(runCtx)
				if err != nil {
					if errors.Is(err, handlers.ErrSyncEnCurso) || errors.Is(err, cvesync.ErrSyncEnCurso) {
						slog.Info("Sincronización omitida: ya hay una en curso", "scheduler", name)
						continue
					}
					slog.Error("Error sincronizando", "scheduler", name, "error", err)
					continue
				}
				slog.Info("Sincronización completada", "scheduler", name, "registros", n)
			}
		}
	}()
}

// wait espera a que terminen los schedulers lanzados. Devuelve false si
// timeout vence antes; con timeout <= 0 espera indefinidamente.
func (g *schedulerGroup) wait(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()

	if timeout <= 0 {
		<-done
		return true
	}

	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}
