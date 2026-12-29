// Package watchapp cruza la watchlist local con el catálogo de CVEs.
package watchapp

import (
	"sort"
	"strconv"
	"strings"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/watchlist"
)

// CVEMatch relaciona una CVE con las etiquetas locales que la afectan.
type CVEMatch struct {
	CVE    catalog.CVE
	Labels []string
}

// Match agrupa por CVE, deduplica etiquetas y ordena por severidad, año e ID.
func Match(items []watchlist.LocalItem, cves []catalog.CVE) []CVEMatch {
	matches := make([]CVEMatch, 0)
	index := make(map[string]int, len(cves))
	for _, cve := range cves {
		labels := make([]string, 0)
		for _, item := range items {
			if watchlist.CoincideProducto(item, cve.Product) {
				labels = append(labels, item.Label)
			}
		}
		if len(labels) == 0 {
			continue
		}
		labels = mergeLabels(nil, labels)
		if at, ok := index[cve.CVEID]; ok {
			matches[at].Labels = mergeLabels(matches[at].Labels, labels)
			continue
		}
		index[cve.CVEID] = len(matches)
		matches = append(matches, CVEMatch{CVE: cve, Labels: labels})
	}

	sort.SliceStable(matches, func(i, j int) bool {
		si := priority.ParseSeverity(matches[i].CVE.Severity)
		sj := priority.ParseSeverity(matches[j].CVE.Severity)
		if si != sj {
			return si > sj
		}
		yi, yj := cveYear(matches[i].CVE.CVEID), cveYear(matches[j].CVE.CVEID)
		if yi != yj {
			return yi > yj
		}
		return matches[i].CVE.CVEID > matches[j].CVE.CVEID
	})
	return matches
}

func mergeLabels(current, extra []string) []string {
	seen := make(map[string]bool, len(current)+len(extra))
	out := make([]string, 0, len(current)+len(extra))
	for _, label := range append(append([]string{}, current...), extra...) {
		if label == "" || seen[label] {
			continue
		}
		seen[label] = true
		out = append(out, label)
	}
	sort.Strings(out)
	return out
}

func cveYear(cveID string) int {
	parts := strings.Split(cveID, "-")
	if len(parts) < 3 || !strings.EqualFold(parts[0], "CVE") {
		return 0
	}
	year, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0
	}
	return year
}
