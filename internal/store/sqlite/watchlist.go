package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

const schemaWatchlist = `CREATE TABLE IF NOT EXISTS watchlist_items (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	label TEXT NOT NULL UNIQUE,
	aliases TEXT NOT NULL DEFAULT '[]',
	created_at TEXT NOT NULL
)`

// WatchlistAll devuelve los ítems locales en orden de alta.
func (s *Store) WatchlistAll(ctx context.Context) ([]watchlist.LocalItem, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, label, aliases, created_at FROM watchlist_items ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer watchlist: %w", err)
	}
	defer rows.Close()

	items := []watchlist.LocalItem{}
	for rows.Next() {
		item, err := scanWatchlist(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: recorrer watchlist: %w", err)
	}
	return items, nil
}

// WatchlistAdd valida, normaliza y guarda un ítem local.
func (s *Store) WatchlistAdd(ctx context.Context, label string, aliases []string) (watchlist.LocalItem, error) {
	label, normalized, err := watchlist.PrepararLocal(label, aliases)
	if err != nil {
		return watchlist.LocalItem{}, err
	}

	existing, err := s.WatchlistAll(ctx)
	if err != nil {
		return watchlist.LocalItem{}, err
	}
	if err := checkWatchlistConflicts(existing, label, normalized); err != nil {
		return watchlist.LocalItem{}, err
	}

	payload, err := json.Marshal(normalized)
	if err != nil {
		return watchlist.LocalItem{}, fmt.Errorf("sqlite: serializar aliases: %w", err)
	}
	created := time.Now().UTC()
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO watchlist_items (label, aliases, created_at) VALUES (?, ?, ?)`,
		label, string(payload), formatTime(created))
	if err != nil {
		return watchlist.LocalItem{}, fmt.Errorf("sqlite: guardar watchlist %s: %w", label, err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return watchlist.LocalItem{}, fmt.Errorf("sqlite: id del watchlist %s: %w", label, err)
	}
	return watchlist.LocalItem{
		ID: id, Label: label, Aliases: normalized, CreatedAt: created,
	}, nil
}

// WatchlistDelete borra un ítem local por id.
func (s *Store) WatchlistDelete(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx,
		`DELETE FROM watchlist_items WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("sqlite: borrar watchlist %d: %w", id, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: filas del watchlist %d: %w", id, err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: id %d", watchlist.ErrNoEncontrado, id)
	}
	return nil
}

func checkWatchlistConflicts(existing []watchlist.LocalItem, label string, aliases []string) error {
	labels := make(map[string]bool, len(existing))
	aliasSet := make(map[string]bool)
	for _, item := range existing {
		labels[item.Label] = true
		for _, alias := range item.Aliases {
			aliasSet[alias] = true
		}
	}
	if labels[label] {
		return fmt.Errorf("%w: %q", watchlist.ErrEtiquetaDuplicada, label)
	}
	for _, alias := range aliases {
		if labels[alias] {
			return fmt.Errorf("%w: el alias %q ya es una etiqueta", watchlist.ErrValidacion, alias)
		}
		if aliasSet[alias] {
			return fmt.Errorf("%w: el alias %q ya pertenece a otro ítem", watchlist.ErrValidacion, alias)
		}
	}
	return nil
}

func scanWatchlist(rows *sql.Rows) (watchlist.LocalItem, error) {
	var (
		item      watchlist.LocalItem
		aliases   string
		createdAt string
	)
	if err := rows.Scan(&item.ID, &item.Label, &aliases, &createdAt); err != nil {
		return watchlist.LocalItem{}, fmt.Errorf("sqlite: escanear watchlist: %w", err)
	}
	if err := json.Unmarshal([]byte(aliases), &item.Aliases); err != nil {
		return watchlist.LocalItem{}, fmt.Errorf("sqlite: aliases inválidos: %w", err)
	}
	if item.Aliases == nil {
		item.Aliases = []string{}
	}
	parsed, err := parseTime(createdAt)
	if err != nil {
		return watchlist.LocalItem{}, err
	}
	item.CreatedAt = parsed
	return item, nil
}
