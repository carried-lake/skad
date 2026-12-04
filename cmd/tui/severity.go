package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/fabian/api-noticias-y-cves/internal/priority"
)

// resolveMinSeverity resuelve el nivel con prioridad del flag sobre la variable
// de entorno; sin ninguno usa ALTA.
func resolveMinSeverity(flagValue string) (priority.Level, error) {
	if strings.TrimSpace(flagValue) != "" {
		level, err := priority.ParseLevel(flagValue)
		if err != nil {
			return priority.LevelDefault, fmt.Errorf("--min-severity: %w", err)
		}
		return level, nil
	}

	if env := strings.TrimSpace(os.Getenv("TUI_MIN_SEVERITY")); env != "" {
		level, err := priority.ParseLevel(env)
		if err != nil {
			return priority.LevelDefault, fmt.Errorf("TUI_MIN_SEVERITY: %w", err)
		}
		return level, nil
	}
	return priority.LevelAlta, nil
}
