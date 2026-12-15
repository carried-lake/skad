package cvesources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeSource struct {
	name  string
	rec   Record
	err   error
	calls int
}

func (f *fakeSource) Name() string { return f.name }

func (f *fakeSource) ByID(context.Context, string) (Record, error) {
	f.calls++
	if f.err != nil {
		return Record{}, f.err
	}
	return f.rec, nil
}

type memoryCache struct {
	records map[string]Record
	saves   int
}

func newMemoryCache() *memoryCache {
	return &memoryCache{records: make(map[string]Record)}
}

func (m *memoryCache) CVECache(_ context.Context, cveID string) (*Record, error) {
	record, ok := m.records[cveID]
	if !ok {
		return nil, ErrNotFound
	}
	return &record, nil
}

func (m *memoryCache) SaveCVECache(_ context.Context, record Record) error {
	m.records[record.CVEID] = record
	m.saves++
	return nil
}

func completeRecord(id string) Record {
	score := 9.8
	return Record{CVEID: id, Description: "base", Severity: "CRITICAL", CVSSScore: &score}
}

func TestChainPrimeraFuenteGana(t *testing.T) {
	first := &fakeSource{name: SourceCIRCL, rec: completeRecord("CVE-2026-1111")}
	second := &fakeSource{name: SourceNVD, rec: completeRecord("CVE-2026-1111")}
	third := &fakeSource{name: SourceEUVD, rec: completeRecord("CVE-2026-1111")}
	chain := NewChain(Options{Sources: []Source{first, second, third}})

	record, err := chain.Resolve(context.Background(), "CVE-2026-1111")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if record.CVEID != "CVE-2026-1111" {
		t.Errorf("CVEID = %q", record.CVEID)
	}
	if second.calls != 0 || third.calls != 0 {
		t.Errorf("fuentes extra consultadas: nvd=%d euvd=%d", second.calls, third.calls)
	}
	if record.Provenance["description"] != SourceCIRCL {
		t.Errorf("procedencia descripción = %q", record.Provenance["description"])
	}
}

func TestChainCompletaCamposFaltantes(t *testing.T) {
	first := &fakeSource{name: SourceCIRCL, rec: Record{CVEID: "CVE-2026-2222", Description: "base", Severity: "HIGH"}}
	score := 7.1
	second := &fakeSource{name: SourceNVD, rec: Record{CVEID: "CVE-2026-2222", CVSSScore: &score, CVSSVector: "CVSS:3.1/X"}}
	chain := NewChain(Options{Sources: []Source{first, second}})

	record, err := chain.Resolve(context.Background(), "CVE-2026-2222")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if record.CVSSScore == nil || *record.CVSSScore != 7.1 {
		t.Errorf("CVSS = %v", record.CVSSScore)
	}
	if record.Provenance["severity"] != SourceCIRCL || record.Provenance["cvss"] != SourceNVD {
		t.Errorf("procedencia = %+v", record.Provenance)
	}
	if record.SeverityBySource[SourceCIRCL] != "HIGH" {
		t.Errorf("severity_by_source = %+v", record.SeverityBySource)
	}
}

func TestChainRespaldoYError(t *testing.T) {
	first := &fakeSource{name: SourceCIRCL, err: fmt.Errorf("%w: 500", ErrUnavailable)}
	second := &fakeSource{name: SourceEUVD, rec: completeRecord("CVE-2026-3333")}
	chain := NewChain(Options{Sources: []Source{first, second}})

	record, err := chain.Resolve(context.Background(), "CVE-2026-3333")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if record.CVEID != "CVE-2026-3333" || record.Provenance["description"] != SourceEUVD {
		t.Errorf("no se usó el respaldo: %+v", record)
	}

	caida := &fakeSource{name: SourceCIRCL, err: fmt.Errorf("%w: 500", ErrUnavailable)}
	caida2 := &fakeSource{name: SourceEUVD, err: fmt.Errorf("%w: timeout", ErrUnavailable)}
	chain = NewChain(Options{Sources: []Source{caida, caida2}})
	_, err = chain.Resolve(context.Background(), "CVE-2026-4444")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, quería ErrUnavailable", err)
	}
	for _, name := range []string{SourceCIRCL, SourceEUVD} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error sin %s: %v", name, err)
		}
	}
}

func TestChainNoEncontradaVsNoDisponible(t *testing.T) {
	notFound := &fakeSource{name: SourceCIRCL, err: ErrNotFound}
	chain := NewChain(Options{Sources: []Source{notFound}})
	_, err := chain.Resolve(context.Background(), "CVE-2026-5555")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, quería ErrNotFound", err)
	}

	caida := &fakeSource{name: SourceCIRCL, err: fmt.Errorf("%w: 503", ErrUnavailable)}
	chain = NewChain(Options{Sources: []Source{caida}})
	_, err = chain.Resolve(context.Background(), "CVE-2026-5555")
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, quería ErrUnavailable", err)
	}
}

func TestChainCacheVigenteSinRed(t *testing.T) {
	cache := newMemoryCache()
	cache.records["CVE-2026-6666"] = Record{
		CVEID: "CVE-2026-6666", Description: "cache", Severity: "HIGH",
		FetchedAt: time.Now().UTC(),
	}
	source := &fakeSource{name: SourceCIRCL, rec: completeRecord("CVE-2026-6666")}
	chain := NewChain(Options{Sources: []Source{source}, Cache: cache, TTL: time.Hour})

	record, err := chain.Resolve(context.Background(), "CVE-2026-6666")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if source.calls != 0 {
		t.Errorf("llamadas = %d, quería 0", source.calls)
	}
	if !record.FromCache || record.Description != "cache" {
		t.Errorf("no se sirvió del caché: %+v", record)
	}
}

func TestChainCacheVencidaRefresca(t *testing.T) {
	cache := newMemoryCache()
	cache.records["CVE-2026-7777"] = Record{
		CVEID: "CVE-2026-7777", Description: "viejo", Severity: "LOW",
		FetchedAt: time.Now().UTC().Add(-48 * time.Hour),
	}
	source := &fakeSource{name: SourceCIRCL, rec: Record{
		CVEID: "CVE-2026-7777", Description: "nuevo", Severity: "CRITICAL",
		CVSSScore: ptr(9.9),
	}}
	chain := NewChain(Options{Sources: []Source{source}, Cache: cache, TTL: time.Hour})

	record, err := chain.Resolve(context.Background(), "CVE-2026-7777")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if record.Description != "nuevo" || record.FromCache {
		t.Errorf("no refrescó: %+v", record)
	}
	if cache.records["CVE-2026-7777"].Description != "nuevo" {
		t.Error("no se guardó el registro nuevo")
	}
}

func TestChainDegradadoSirveStale(t *testing.T) {
	cache := newMemoryCache()
	fetched := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	cache.records["CVE-2026-8888"] = Record{
		CVEID: "CVE-2026-8888", Description: "cache", Severity: "HIGH", FetchedAt: fetched,
	}
	caida := &fakeSource{name: SourceCIRCL, err: fmt.Errorf("%w: 500", ErrUnavailable)}
	chain := NewChain(Options{Sources: []Source{caida}, Cache: cache, TTL: time.Hour})

	record, err := chain.Resolve(context.Background(), "CVE-2026-8888")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !record.Stale || !record.FromCache {
		t.Errorf("no se marcó stale: %+v", record)
	}
	if !record.FetchedAt.Equal(fetched) {
		t.Errorf("FetchedAt = %v, quería %v", record.FetchedAt, fetched)
	}
	if len(record.Warnings) == 0 {
		t.Error("sin warning de degradación")
	}
}

func ptr(value float64) *float64 { return &value }
