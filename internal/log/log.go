package log

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Init configura el logger por defecto de slog para que escriba en JSON a
// stdout y, a la vez, a un archivo rotado por día dentro de dir. Devuelve una
// función de cierre para liberar el archivo durante el apagado.
func Init(level, dir string) (func() error, error) {
	lvl, err := parseLevel(level)
	if err != nil {
		return nil, err
	}

	file, err := openDailyFile(dir)
	if err != nil {
		return nil, err
	}

	writer := io.MultiWriter(os.Stdout, file)

	handler := slog.NewJSONHandler(writer, &slog.HandlerOptions{
		Level: lvl,
	})
	slog.SetDefault(slog.New(handler))

	return file.Close, nil
}

// InitFile configura slog para escribir solo en path, sin tocar stdout. La TUI
// usa este modo para que la interfaz no se mezcle con los logs.
func InitFile(level, path string) (func() error, error) {
	lvl, err := parseLevel(level)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("log: ruta de archivo vacía")
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("log: no se pudo crear %s: %w", dir, err)
		}
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("log: no se pudo abrir %s: %w", path, err)
	}

	handler := slog.NewJSONHandler(file, &slog.HandlerOptions{Level: lvl})
	slog.SetDefault(slog.New(handler))

	return file.Close, nil
}

func parseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("log: nivel desconocido %q (usa debug|info|warn|error)", s)
	}
}

// dailyFile rota el archivo de log cada día, escribiendo a app-YYYY-MM-DD.log.
type dailyFile struct {
	mu   sync.Mutex
	dir  string
	file *os.File
	date string
}

func openDailyFile(dir string) (*dailyFile, error) {
	if dir == "" {
		dir = "logs"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("log: no se pudo crear %s: %w", dir, err)
	}

	df := &dailyFile{dir: dir}
	if err := df.rotate(time.Now()); err != nil {
		return nil, err
	}
	return df, nil
}

func (d *dailyFile) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.rotate(time.Now()); err != nil {
		return 0, err
	}
	return d.file.Write(p)
}

func (d *dailyFile) rotate(now time.Time) error {
	date := now.Format("2006-01-02")
	if d.file != nil && d.date == date {
		return nil
	}

	f, err := os.OpenFile(
		filepath.Join(d.dir, "app-"+date+".log"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY,
		0o644,
	)
	if err != nil {
		return fmt.Errorf("log: no se pudo abrir el archivo: %w", err)
	}

	if d.file != nil {
		d.file.Close()
	}
	d.file = f
	d.date = date
	return nil
}

func (d *dailyFile) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.file == nil {
		return nil
	}
	err := d.file.Close()
	d.file = nil
	return err
}
