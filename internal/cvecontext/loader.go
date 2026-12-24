// Package cvecontext obtiene y normaliza el contexto externo de un CVE:
// menciones de Hacker News y referencias de NVD, con caché local por fuente.
package cvecontext

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/fabian/skad/internal/hackernews"
	"github.com/fabian/skad/internal/nvd"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/voz"
)

const (
	cachePrefix = "hn:"
	nvdPrefix   = "nvd:"
	cacheTTL    = 24 * time.Hour
	maxItems    = 3

	// DefaultFixturePath es el fixture del modo --fixtures.
	DefaultFixturePath = "demo/cve-context.json"
)

// Mention es un titular de Hacker News asociado al CVE.
type Mention struct {
	Title    string `json:"title"`
	URL      string `json:"url"`
	Domain   string `json:"domain"`
	Points   int    `json:"points"`
	Comments int    `json:"comments"`
	Date     string `json:"date"`
}

// Reference es una referencia oficial o de terceros publicada por NVD.
type Reference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

// EstadoFuente expone la frescura estructurada de una fuente.
type EstadoFuente = voz.EstadoFuente

const (
	Vigente  = voz.Vigente
	Respaldo = voz.Respaldo
	Caida    = voz.Caida
)

type HNResult struct {
	Mentions  []Mention    `json:"mentions"`
	UpdatedAt time.Time    `json:"updated_at"`
	Status    EstadoFuente `json:"status,omitempty"`
	Warning   string       `json:"warning,omitempty"`
}

type NVDResult struct {
	References          []Reference  `json:"references"`
	UpdatedAt           time.Time    `json:"updated_at"`
	Status              EstadoFuente `json:"status,omitempty"`
	VendorAdvisory      bool         `json:"vendor_advisory,omitempty"`
	VendorAdvisoryKnown bool         `json:"vendor_advisory_known,omitempty"`
	VendorAdvisoryURL   string       `json:"vendor_advisory_url,omitempty"`
	Warning             string       `json:"warning,omitempty"`
}

// HNClient abstrae la búsqueda para poder testear sin red.
type HNClient interface {
	SearchStories(ctx context.Context, cveID string) ([]hackernews.SearchStory, error)
}

// NVDClient abstrae la consulta de un CVE y expone su espaciado de requests.
type NVDClient interface {
	GetByID(ctx context.Context, cveID string) (*nvd.CVE, error)
	Delay() time.Duration
}

// CacheStore es la parte de store.Store que usa el contexto.
type CacheStore interface {
	Cache(ctx context.Context, name string) (*store.Cache, error)
	SaveCache(ctx context.Context, entry store.Cache) error
}

// Options configura el loader; todo el I/O queda inyectado.
type Options struct {
	HN          HNClient
	NVD         NVDClient
	Cache       CacheStore
	Fixtures    bool
	FixturePath string
	Now         func() time.Time
}

// Loader obtiene HN y NVD por separado para que la TUI pinte cada fuente en
// cuanto esté lista.
type Loader struct {
	hn          HNClient
	nvd         NVDClient
	cache       CacheStore
	fixtures    bool
	fixturePath string
	now         func() time.Time
	nvdLimiter  *rate.Limiter

	fixtureOnce sync.Once
	fixtureData map[string]fixtureEntry
	fixtureErr  error
}

type fixtureEntry struct {
	UpdatedAt time.Time   `json:"updated_at"`
	HN        []Mention   `json:"hn"`
	NVD       []Reference `json:"nvd"`
}

// New construye el loader con la política de caché y de fixtures.
func New(opts Options) *Loader {
	loader := &Loader{
		hn:          opts.HN,
		nvd:         opts.NVD,
		cache:       opts.Cache,
		fixtures:    opts.Fixtures,
		fixturePath: opts.FixturePath,
		now:         opts.Now,
	}
	if loader.fixturePath == "" {
		loader.fixturePath = DefaultFixturePath
	}
	if loader.now == nil {
		loader.now = time.Now
	}
	loader.nvdLimiter = rate.NewLimiter(rate.Inf, 1)
	if opts.NVD != nil && opts.NVD.Delay() > 0 {
		loader.nvdLimiter = rate.NewLimiter(rate.Every(opts.NVD.Delay()), 1)
	}
	return loader
}

// LoadHN devuelve las menciones del CVE, usando caché de 24 h y degradando
// con la entrada vencida si la red falla.
func (l *Loader) LoadHN(ctx context.Context, cveID string) (HNResult, error) {
	id := normalizeID(cveID)
	if l.fixtures {
		return l.fixtureHN(id)
	}
	if l.hn == nil {
		return HNResult{Status: Caida}, errors.New("cvecontext: cliente HN no configurado")
	}

	now := l.now()
	cached, fresh := l.readHN(ctx, id)
	if fresh {
		return cached, nil
	}

	stories, err := l.hn.SearchStories(ctx, id)
	if err != nil {
		if cached.UpdatedAt.IsZero() {
			return HNResult{Status: Caida}, err
		}
		return degradedHN(cached), nil
	}

	result := HNResult{Mentions: normalizeMentions(stories), UpdatedAt: now, Status: Vigente}
	l.save(ctx, cachePrefix+id, now, result)
	return result, nil
}

// LoadNVD devuelve las referencias del CVE con caché independiente de HN.
func (l *Loader) LoadNVD(ctx context.Context, cveID string) (NVDResult, error) {
	id := normalizeID(cveID)
	if l.fixtures {
		return l.fixtureNVD(id)
	}
	if l.nvd == nil {
		return NVDResult{Status: Caida}, errors.New("cvecontext: cliente NVD no configurado")
	}

	now := l.now()
	cached, fresh := l.readNVD(ctx, id)
	if fresh {
		return cached, nil
	}

	if err := l.nvdLimiter.Wait(ctx); err != nil {
		return NVDResult{Status: Caida}, err
	}
	cve, err := l.nvd.GetByID(ctx, id)
	if err != nil {
		if cached.UpdatedAt.IsZero() {
			return NVDResult{Status: Caida}, err
		}
		return degradedNVD(cached), nil
	}

	refs := []Reference{}
	vendorAdvisory, vendorURL := false, ""
	if cve != nil {
		refs, vendorAdvisory, vendorURL = analyzeReferences(cve.References)
	}
	result := NVDResult{
		References:          refs,
		UpdatedAt:           now,
		Status:              Vigente,
		VendorAdvisory:      vendorAdvisory,
		VendorAdvisoryKnown: true,
		VendorAdvisoryURL:   vendorURL,
	}
	l.save(ctx, nvdPrefix+id, now, result)
	return result, nil
}

func (l *Loader) fixtureHN(cveID string) (HNResult, error) {
	entry, ok, err := l.fixtureEntry(cveID)
	if err != nil {
		return HNResult{}, err
	}
	if !ok {
		return HNResult{Status: Vigente}, nil
	}
	mentions := entry.HN
	if len(mentions) > maxItems {
		mentions = mentions[:maxItems]
	}
	return HNResult{
		Mentions:  append([]Mention(nil), mentions...),
		UpdatedAt: entry.UpdatedAt,
		Status:    Vigente,
	}, nil
}

func (l *Loader) fixtureNVD(cveID string) (NVDResult, error) {
	entry, ok, err := l.fixtureEntry(cveID)
	if err != nil {
		return NVDResult{}, err
	}
	if !ok {
		return NVDResult{Status: Vigente, VendorAdvisoryKnown: true}, nil
	}
	all := append([]Reference(nil), entry.NVD...)
	sortReferences(all)
	vendorAdvisory, vendorURL := vendorInReferences(all)
	refs := all
	if len(refs) > maxItems {
		refs = refs[:maxItems]
	}
	return NVDResult{
		References:          append([]Reference(nil), refs...),
		UpdatedAt:           entry.UpdatedAt,
		Status:              Vigente,
		VendorAdvisory:      vendorAdvisory,
		VendorAdvisoryKnown: true,
		VendorAdvisoryURL:   vendorURL,
	}, nil
}

func (l *Loader) fixtureEntry(cveID string) (fixtureEntry, bool, error) {
	l.fixtureOnce.Do(func() {
		data, err := os.ReadFile(l.fixturePath)
		if err != nil {
			l.fixtureErr = err
			return
		}
		l.fixtureData = map[string]fixtureEntry{}
		l.fixtureErr = json.Unmarshal(data, &l.fixtureData)
	})
	if l.fixtureErr != nil {
		return fixtureEntry{}, false, l.fixtureErr
	}
	entry, ok := l.fixtureData[cveID]
	return entry, ok, nil
}

// readHN devuelve la entrada aunque esté vencida; fresh indica vigencia.
func (l *Loader) readHN(ctx context.Context, cveID string) (HNResult, bool) {
	entry, ok := l.readCache(ctx, cachePrefix+cveID)
	if !ok {
		return HNResult{}, false
	}
	var result HNResult
	if err := json.Unmarshal(entry.Payload, &result); err != nil {
		return HNResult{}, false
	}
	if result.UpdatedAt.IsZero() {
		result.UpdatedAt = entry.UpdatedAt
	}
	if result.Status == "" && !result.UpdatedAt.IsZero() {
		result.Status = Vigente
	}
	return result, l.fresh(entry.UpdatedAt)
}

func (l *Loader) readNVD(ctx context.Context, cveID string) (NVDResult, bool) {
	entry, ok := l.readCache(ctx, nvdPrefix+cveID)
	if !ok {
		return NVDResult{}, false
	}
	var result NVDResult
	if err := json.Unmarshal(entry.Payload, &result); err != nil {
		return NVDResult{}, false
	}
	if result.UpdatedAt.IsZero() {
		result.UpdatedAt = entry.UpdatedAt
	}
	if result.Status == "" && !result.UpdatedAt.IsZero() {
		result.Status = Vigente
	}
	return result, l.fresh(entry.UpdatedAt) && result.VendorAdvisoryKnown
}

func (l *Loader) readCache(ctx context.Context, name string) (*store.Cache, bool) {
	if l.cache == nil {
		return nil, false
	}
	entry, err := l.cache.Cache(ctx, name)
	if err != nil || entry == nil {
		return nil, false
	}
	return entry, true
}

func (l *Loader) fresh(updatedAt time.Time) bool {
	if updatedAt.IsZero() {
		return false
	}
	return l.now().Sub(updatedAt) < cacheTTL
}

func (l *Loader) save(ctx context.Context, name string, updatedAt time.Time, value any) {
	if l.cache == nil {
		return
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return
	}
	_ = l.cache.SaveCache(ctx, store.Cache{
		Name:      name,
		UpdatedAt: updatedAt,
		Payload:   payload,
	})
}

func degradedHN(cached HNResult) HNResult {
	cached.Status = Respaldo
	cached.Warning = degradedWarning(cached.UpdatedAt)
	return cached
}

func degradedNVD(cached NVDResult) NVDResult {
	cached.Status = Respaldo
	cached.Warning = degradedWarning(cached.UpdatedAt)
	return cached
}

func degradedWarning(updatedAt time.Time) string {
	return fmt.Sprintf("caché desactualizada del %s", updatedAt.Format("2006-01-02"))
}

func normalizeID(cveID string) string {
	return strings.ToUpper(strings.TrimSpace(cveID))
}

func normalizeMentions(stories []hackernews.SearchStory) []Mention {
	mentions := make([]Mention, 0, len(stories))
	for _, story := range stories {
		title := strings.TrimSpace(story.Title)
		if title == "" {
			continue
		}
		mentions = append(mentions, Mention{
			Title:    title,
			URL:      story.URL,
			Domain:   story.Domain,
			Points:   story.Points,
			Comments: story.Comments,
			Date:     story.Date,
		})
	}
	sortMentions(mentions)
	if len(mentions) > maxItems {
		mentions = mentions[:maxItems]
	}
	return mentions
}

func sortMentions(mentions []Mention) {
	sort.SliceStable(mentions, func(i, j int) bool {
		return mentionLess(mentions[i], mentions[j])
	})
}

func mentionLess(a, b Mention) bool {
	if a.Points != b.Points {
		return a.Points > b.Points
	}
	if a.Date != b.Date {
		return a.Date > b.Date
	}
	return a.URL < b.URL
}

// tagWeight prioriza prensa y terceros sobre aviso del proveedor, exploit y
// parche, según el diseño.
func tagWeight(tags []string) int {
	weights := map[string]int{
		"Press/Media":          5,
		"Third Party Advisory": 5,
		"Exploit":              4,
		"Vendor Advisory":      3,
		"Patch":                3,
		"Mailing List":         2,
		"Issue Tracking":       1,
	}
	weight := 0
	for _, tag := range tags {
		if value, ok := weights[tag]; ok && value > weight {
			weight = value
		}
	}
	return weight
}

var (
	uuidSource  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	sourceNames = map[string]string{
		"af854a3a-2127-422b-91ae-364da2661108": "CVE Program",
		"134c704f-9b21-4f2e-91b3-4a467353bcc0": "CISA-ADP",
	}
)

// ReferenceSource traduce los orgId UUID de NVD a un nombre legible.
func ReferenceSource(source, link string) string {
	source = strings.TrimSpace(source)
	if name, ok := sourceNames[strings.ToLower(source)]; ok {
		return name
	}
	if !uuidSource.MatchString(source) {
		return source
	}
	parsed, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(parsed.Hostname()), "www.")
}

func analyzeReferences(refs []nvd.Reference) ([]Reference, bool, string) {
	out := make([]Reference, 0, len(refs))
	for _, ref := range refs {
		link := strings.TrimSpace(ref.URL)
		parsed, err := url.Parse(link)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}
		out = append(out, Reference{
			URL:    link,
			Source: ReferenceSource(ref.Source, link),
			Tags:   append([]string(nil), ref.Tags...),
		})
	}
	sortReferences(out)
	vendor, vendorURL := vendorInReferences(out)
	if len(out) > maxItems {
		out = out[:maxItems]
	}
	return out, vendor, vendorURL
}

func vendorInReferences(refs []Reference) (bool, string) {
	found := false
	link := ""
	for _, ref := range refs {
		for _, tag := range ref.Tags {
			if strings.EqualFold(strings.TrimSpace(tag), "Vendor Advisory") {
				found = true
				if link == "" {
					link = ref.URL
				}
			}
		}
	}
	return found, link
}

func sortReferences(refs []Reference) {
	sort.SliceStable(refs, func(i, j int) bool {
		return referenceLess(refs[i], refs[j])
	})
}

func referenceLess(a, b Reference) bool {
	wa, wb := tagWeight(a.Tags), tagWeight(b.Tags)
	if wa != wb {
		return wa > wb
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	return a.URL < b.URL
}
