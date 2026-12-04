package enrich

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// EPSSEntry es el score y el percentil de una CVE.
type EPSSEntry struct {
	Score      float64
	Percentile float64
}

// EPSSCatalog es el CSV de FIRST parseado.
type EPSSCatalog struct {
	ModelVersion string
	ScoreDate    time.Time
	Scores       map[string]EPSSEntry
}

// ParseEPSS lee el CSV de FIRST. Si cveIDs está vacío guarda todas las filas.
func ParseEPSS(data []byte, cveIDs []string) (*EPSSCatalog, error) {
	catalog := &EPSSCatalog{Scores: make(map[string]EPSSEntry)}
	wanted := normalizeIDs(cveIDs)
	reader, err := epssReader(data)
	if err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	header := false
	rows := 0
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		if strings.HasPrefix(text, "#") {
			parseEPSSHeaderMetadata(catalog, text)
			continue
		}
		if !header {
			if strings.EqualFold(text, "cve,epss,percentile") {
				header = true
				continue
			}
			return nil, fmt.Errorf("formato inesperado: falta cabecera cve,epss,percentile")
		}

		row, err := parseEPSSRow(text, line)
		if err != nil {
			return nil, err
		}
		rows++
		if wantedCVE(wanted, row.id) {
			catalog.Scores[row.id] = EPSSEntry{Score: row.score, Percentile: row.percentile}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("formato inesperado: %w", err)
	}
	if !header {
		return nil, fmt.Errorf("formato inesperado: falta cabecera cve,epss,percentile")
	}
	if rows == 0 {
		return nil, fmt.Errorf("formato inesperado: sin filas de scores")
	}
	return catalog, nil
}

type epssRow struct {
	id         string
	score      float64
	percentile float64
}

func epssReader(data []byte) (io.Reader, error) {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("formato inesperado: gzip inválido: %w", err)
		}
		return reader, nil
	}
	return bytes.NewReader(data), nil
}

func parseEPSSRow(text string, line int) (epssRow, error) {
	parts := strings.Split(text, ",")
	if len(parts) != 3 {
		return epssRow{}, fmt.Errorf("formato inesperado: línea %d con %d campos", line, len(parts))
	}
	id := normalizeCVE(parts[0])
	if id == "" {
		return epssRow{}, fmt.Errorf("formato inesperado: línea %d sin cve", line)
	}
	score, err := parseProbability(parts[1])
	if err != nil {
		return epssRow{}, fmt.Errorf("formato inesperado: línea %d: %w", line, err)
	}
	percentile, err := parseProbability(parts[2])
	if err != nil {
		return epssRow{}, fmt.Errorf("formato inesperado: línea %d: %w", line, err)
	}
	return epssRow{id: id, score: score, percentile: percentile}, nil
}

func parseProbability(value string) (float64, error) {
	parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil {
		return 0, fmt.Errorf("valor no numérico %q", value)
	}
	if parsed < 0 || parsed > 1 {
		return 0, fmt.Errorf("valor fuera de rango %q", value)
	}
	return parsed, nil
}

func parseEPSSHeaderMetadata(catalog *EPSSCatalog, line string) {
	for _, part := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
		key, value, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model_version":
			catalog.ModelVersion = strings.TrimSpace(value)
		case "score_date":
			if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value)); err == nil {
				catalog.ScoreDate = parsed
			}
		}
	}
}

func parseEPSSMarks(data []byte, wanted map[string]bool) (map[string]Mark, time.Time, error) {
	catalog, err := ParseEPSS(data, mapKeys(wanted))
	if err != nil {
		return nil, time.Time{}, err
	}
	marks := make(map[string]Mark, len(catalog.Scores))
	for id, entry := range catalog.Scores {
		score := entry.Score
		percentile := entry.Percentile
		marks[id] = Mark{EPSS: &score, EPSSPercentile: &percentile}
	}
	return marks, catalog.ScoreDate, nil
}

func mapKeys(values map[string]bool) []string {
	if values == nil {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}
