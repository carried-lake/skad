package cvesources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fabian/skad/internal/progress"
)

// Source resuelve una CVE por identificador.
type Source interface {
	Name() string
	ByID(ctx context.Context, cveID string) (Record, error)
}

// Lister expone el listado incremental de una fuente; es opcional.
type Lister interface {
	List(ctx context.Context, since time.Time) ([]string, error)
}

// Cache persiste el registro fusionado por CVE.
type Cache interface {
	CVECache(ctx context.Context, cveID string) (*Record, error)
	SaveCVECache(ctx context.Context, record Record) error
}

// DefaultTTL es el vencimiento por defecto del caché por CVE.
const DefaultTTL = 24 * time.Hour

// Options configura una Chain.
type Options struct {
	Sources []Source
	Cache   Cache
	TTL     time.Duration
	Now     func() time.Time
}

// Chain consulta las fuentes en orden y fusiona sus campos.
type Chain struct {
	sources []Source
	cache   Cache
	ttl     time.Duration
	now     func() time.Time
}

// NewChain arma la cadena con los valores normalizados.
func NewChain(opts Options) *Chain {
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Chain{sources: append([]Source{}, opts.Sources...), cache: opts.Cache, ttl: ttl, now: now}
}

// Sources devuelve las fuentes en orden.
func (c *Chain) Sources() []Source {
	if c == nil {
		return nil
	}
	return append([]Source{}, c.sources...)
}

// Resolve devuelve la CVE fusionada. Un registro vencido del caché solo se
// sirve marcado como Stale cuando todas las fuentes fallan.
func (c *Chain) Resolve(ctx context.Context, cveID string) (Record, error) {
	id := normalizeID(cveID)
	if id == "" {
		return Record{}, fmt.Errorf("%w: identificador vacío", ErrInvalidPayload)
	}
	if c == nil {
		return Record{}, ErrUnavailable
	}

	now := c.now()
	cached, _ := c.readCache(ctx, id)
	if cached != nil && now.Sub(cached.FetchedAt) < c.ttl {
		cached.FromCache = true
		return *cached, nil
	}

	record := Record{CVEID: id, Provenance: make(map[string]string)}
	found, unavailable, allNotFound := false, false, true
	seen := make(map[string]bool)

	for _, source := range c.sources {
		if source == nil {
			continue
		}
		name := source.Name()
		if seen[name] {
			continue
		}
		seen[name] = true

		result, err := source.ByID(ctx, id)
		switch {
		case err == nil:
			found = true
			allNotFound = false
			Merge(&record, result, name)
			record.ApplyStatus(SourceStatus{Name: name, Status: StatusOK, FetchedAt: now})
		case errors.Is(err, ErrNotFound):
			record.ApplyStatus(SourceStatus{Name: name, Status: StatusNotFound, FetchedAt: now})
		case errors.Is(err, ErrSkipped):
			record.ApplyStatus(SourceStatus{Name: name, Status: StatusSkipped, FetchedAt: now})
		default:
			unavailable = true
			allNotFound = false
			record.ApplyStatus(SourceStatus{Name: name, Status: StatusUnavailable, FetchedAt: now, Error: err.Error()})
		}
		if found && record.Complete() {
			break
		}
	}

	if !found {
		if cached != nil {
			stale := *cached
			stale.FromCache = true
			stale.Stale = true
			stale.Sources = append(stale.Sources, record.Sources...)
			stale.Warnings = append(stale.Warnings,
				fmt.Sprintf("fuentes sin respuesta; se usa caché de %s", cached.FetchedAt.Format("2006-01-02 15:04")))
			return stale, nil
		}
		if allNotFound {
			return record, ErrNotFound
		}
		return record, fmt.Errorf("%w: %s", ErrUnavailable, joinedNames(record.Sources))
	}

	record.FetchedAt = now
	record.Warnings = append(record.Warnings, cacheWarnings(record, unavailable)...)
	c.writeCache(ctx, record)
	return record, nil
}

// ResolveMany resuelve un conjunto con concurrencia acotada y agrega el estado
// de cada fuente en una sola lista.
func (c *Chain) ResolveMany(ctx context.Context, ids []string, concurrency int) (map[string]Record, []SourceStatus, []string) {
	if concurrency <= 0 {
		concurrency = 4
	}

	records := make(map[string]Record, len(ids))
	seen := make(map[string]bool, len(ids))
	idsUnicos := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := normalizeID(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		idsUnicos = append(idsUnicos, id)
	}
	firstSource := ""
	if len(c.sources) > 0 && c.sources[0] != nil {
		firstSource = c.sources[0].Name()
	}
	if len(idsUnicos) > 0 {
		progress.Emit(ctx, progress.Event{
			Phase: progress.PhaseMetadata, Source: firstSource,
			State: progress.StateConsulting, Current: 0, Total: len(idsUnicos),
		})
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	guard := make(chan struct{}, concurrency)
	done := 0

	warnings := make([]string, 0)
	statuses := make(map[string]SourceStatus)

	for _, id := range idsUnicos {
		wg.Add(1)
		guard <- struct{}{}
		go func(cveID string) {
			defer wg.Done()
			defer func() { <-guard }()

			record, err := c.Resolve(ctx, cveID)
			mu.Lock()
			for _, status := range record.Sources {
				current, ok := statuses[status.Name]
				if !ok || statusRank(status.Status) > statusRank(current.Status) {
					statuses[status.Name] = status
				}
			}
			for _, warning := range record.Warnings {
				warnings = appendUnique(warnings, warning)
			}
			if err == nil {
				records[cveID] = record
			}
			done++
			actual := done
			fuentes := append([]SourceStatus(nil), record.Sources...)
			desdeCache := record.FromCache
			fallo := err != nil
			mu.Unlock()

			if len(fuentes) == 0 {
				estado := progress.StateOK
				if fallo {
					estado = progress.StateError
				} else if desdeCache {
					estado = progress.StateCache
				}
				progress.Emit(ctx, progress.Event{
					Phase: progress.PhaseMetadata, Source: firstSource, State: estado,
					Current: actual, Total: len(idsUnicos), Detail: cveID,
				})
				return
			}
			for _, status := range fuentes {
				progress.Emit(ctx, progress.Event{
					Phase: progress.PhaseMetadata, Source: status.Name,
					State:   estadoProgresoFuente(status.Status),
					Current: actual, Total: len(idsUnicos), Detail: cveID,
				})
			}
		}(id)
	}
	wg.Wait()

	out := make([]SourceStatus, 0, len(statuses))
	for _, status := range statuses {
		out = append(out, status)
	}
	sortStatuses(out)
	return records, out, warnings
}

// List pide a la primera fuente que soporte listado los CVEs desde `since`.
func (c *Chain) List(ctx context.Context, since time.Time) ([]string, string, error) {
	if c == nil {
		return nil, "", ErrUnavailable
	}
	var errs []error
	for _, source := range c.sources {
		lister, ok := source.(Lister)
		if !ok {
			continue
		}
		ids, err := lister.List(ctx, since)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", source.Name(), err))
			continue
		}
		return ids, source.Name(), nil
	}
	if len(errs) > 0 {
		return nil, "", errors.Join(errs...)
	}
	return nil, "", fmt.Errorf("%w: ninguna fuente soporta listado", ErrUnavailable)
}

func (c *Chain) readCache(ctx context.Context, cveID string) (*Record, error) {
	if c.cache == nil {
		return nil, ErrNotFound
	}
	return c.cache.CVECache(ctx, cveID)
}

func (c *Chain) writeCache(ctx context.Context, record Record) {
	if c.cache == nil || record.CVEID == "" {
		return
	}
	_ = c.cache.SaveCVECache(ctx, record)
}

func estadoProgresoFuente(status string) string {
	switch status {
	case StatusOK:
		return progress.StateOK
	case StatusSkipped, StatusNotFound:
		return progress.StateSkipped
	default:
		return progress.StateError
	}
}

func statusRank(status string) int {
	switch status {
	case StatusUnavailable:
		return 3
	case StatusOK:
		return 2
	case StatusSkipped:
		return 1
	default:
		return 0
	}
}

func joinedNames(statuses []SourceStatus) string {
	names := make([]string, 0, len(statuses))
	for _, status := range statuses {
		if status.Name != "" && status.Status == StatusUnavailable {
			names = append(names, status.Name)
		}
	}
	if len(names) == 0 {
		return "ninguna fuente"
	}
	return strings.Join(names, ", ")
}

func cacheWarnings(record Record, unavailable bool) []string {
	if !unavailable {
		return nil
	}
	return []string{"metadatos parciales: " + joinedNames(record.Sources)}
}
