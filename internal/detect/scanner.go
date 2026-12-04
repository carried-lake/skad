package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// PinnedVersion y PinnedSHA256 son la versión de Trivy que fija la demo.
// v0.69.4, v0.69.5 y v0.69.6 fueron versiones comprometidas
// (GHSA-69fq-xp46-6x23).
const (
	PinnedVersion = "0.77.0"
	PinnedSHA256  = "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
)

const defaultTimeout = 10 * time.Minute

// DefaultSkipDirs evita que el escaneo del host recorra sistemas virtuales y
// datos grandes que no aportan paquetes del sistema.
var DefaultSkipDirs = []string{
	"/proc", "/sys", "/dev", "/run", "/tmp",
	"/home", "/root", "/media", "/mnt", "/srv",
	"/var/lib/containers", "/var/lib/docker",
	"/var/lib/mysql", "/var/lib/postgresql",
}

// Runner abstrae la ejecución de Trivy y podman para poder testear con dobles.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Options configura un Scanner.
type Options struct {
	Binary           string
	RootfsPath       string
	CacheDir         string
	Timeout          time.Duration
	Runner           Runner
	SkipDirs         []string
	SkipVersionCheck bool
}

// Scanner ejecuta Trivy y traduce su salida.
type Scanner struct {
	opts           Options
	runner         Runner
	versionChecked bool
	versionErr     error
}

// NewScanner crea un scanner con los valores por defecto de la demo.
func NewScanner(opts Options) *Scanner {
	if strings.TrimSpace(opts.Binary) == "" {
		opts.Binary = "trivy"
	}
	if strings.TrimSpace(opts.RootfsPath) == "" {
		opts.RootfsPath = "/"
	}
	if strings.TrimSpace(opts.CacheDir) == "" {
		if dir := strings.TrimSpace(os.Getenv("TRIVY_CACHE_DIR")); dir != "" {
			opts.CacheDir = dir
		} else if dir, err := os.UserCacheDir(); err == nil {
			opts.CacheDir = filepath.Join(dir, "trivy")
		}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	if len(opts.SkipDirs) == 0 {
		opts.SkipDirs = append([]string{}, DefaultSkipDirs...)
	}

	runner := opts.Runner
	if runner == nil {
		runner = execRunner{timeout: opts.Timeout}
	}
	return &Scanner{opts: opts, runner: runner}
}

// Rootfs escanea el sistema de archivos del host.
func (s *Scanner) Rootfs(ctx context.Context) (*Report, error) {
	args := []string{"rootfs", s.opts.RootfsPath}
	args = append(args, s.commonArgs(true)...)
	return s.run(ctx, args, s.opts.RootfsPath, KindHost)
}

// Image escanea una imagen de contenedor. Si Trivy no encuentra el socket de
// podman, exporta la imagen con podman save y escanea el archivo.
func (s *Scanner) Image(ctx context.Context, image string) (*Report, error) {
	args := []string{"image", image}
	args = append(args, s.commonArgs(false)...)

	report, err := s.run(ctx, args, image, KindImage)
	if err == nil {
		return report, nil
	}

	fallback, fallbackErr := s.imageFromArchive(ctx, image)
	if fallbackErr != nil {
		return nil, fmt.Errorf("detect: trivy image %s: %w; fallback con podman: %v", image, err, fallbackErr)
	}
	fallback.Warnings = append(fallback.Warnings,
		"se usó podman save porque Trivy no encontró el socket: "+err.Error())
	return fallback, nil
}

func (s *Scanner) imageFromArchive(ctx context.Context, image string) (*Report, error) {
	dir, err := os.MkdirTemp("", "detect-image-*")
	if err != nil {
		return nil, fmt.Errorf("crear directorio temporal: %w", err)
	}
	defer os.RemoveAll(dir)

	archive := filepath.Join(dir, "image.tar")
	if _, err := s.runner.Run(ctx, "podman", "save", "--format", "docker-archive", "-o", archive, image); err != nil {
		return nil, fmt.Errorf("podman save %s: %w", image, err)
	}

	args := []string{"image", "--input", archive}
	args = append(args, s.commonArgs(false)...)
	return s.run(ctx, args, image, KindImage)
}

func (s *Scanner) commonArgs(host bool) []string {
	args := []string{"--scanners", "vuln", "--format", "json", "--quiet"}
	if s.opts.CacheDir != "" {
		args = append(args, "--cache-dir", s.opts.CacheDir)
	}
	if host {
		args = append(args, "--pkg-types", "os")
		for _, dir := range s.opts.SkipDirs {
			args = append(args, "--skip-dirs", dir)
		}
	}
	return args
}

func (s *Scanner) run(ctx context.Context, args []string, target, kind string) (*Report, error) {
	if err := s.verifyVersion(ctx); err != nil {
		return nil, err
	}

	data, err := s.runner.Run(ctx, s.opts.Binary, args...)
	var warnings []string
	if err != nil && s.hasCachedDB() {
		retry := append(append([]string{}, args...), "--skip-db-update")
		data, err = s.runner.Run(ctx, s.opts.Binary, retry...)
		if err == nil {
			warnings = append(warnings, "base Trivy sin actualizar: se usó el caché local")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("detect: ejecutar %s: %w", s.opts.Binary, err)
	}

	report, err := Parse(data, target, kind)
	if err != nil {
		return nil, err
	}
	report.Warnings = append(report.Warnings, warnings...)
	report.DatabaseDate = s.databaseDate()
	if report.DatabaseDate.IsZero() {
		report.Warnings = append(report.Warnings, "no se pudo leer la fecha de la base de Trivy")
	}
	return report, nil
}

func (s *Scanner) verifyVersion(ctx context.Context) error {
	if s.opts.SkipVersionCheck {
		return nil
	}
	if s.versionChecked {
		return s.versionErr
	}
	s.versionChecked = true

	out, err := s.runner.Run(ctx, s.opts.Binary, "version", "--format", "json")
	if err != nil {
		s.versionErr = fmt.Errorf("detect: no se pudo ejecutar %s: %w", s.opts.Binary, err)
		return s.versionErr
	}

	var version struct {
		Version string `json:"Version"`
	}
	if err := json.Unmarshal(out, &version); err != nil {
		s.versionErr = fmt.Errorf("detect: no se pudo leer la versión de %s: %w", s.opts.Binary, err)
		return s.versionErr
	}

	got := strings.TrimSpace(version.Version)
	switch got {
	case "0.69.4", "0.69.5", "0.69.6":
		s.versionErr = fmt.Errorf("detect: Trivy %s está comprometida (GHSA-69fq-xp46-6x23); instale %s", got, PinnedVersion)
	case PinnedVersion:
		s.versionErr = nil
	default:
		s.versionErr = fmt.Errorf("detect: se requiere Trivy %s fijada por checksum; encontrado %q", PinnedVersion, got)
	}
	return s.versionErr
}

func (s *Scanner) databasePath() string {
	if s.opts.CacheDir == "" {
		return ""
	}
	return filepath.Join(s.opts.CacheDir, "db", "metadata.json")
}

func (s *Scanner) hasCachedDB() bool {
	path := s.databasePath()
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0
}

func (s *Scanner) databaseDate() time.Time {
	path := s.databasePath()
	if path == "" {
		return time.Time{}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}
	}
	var metadata struct {
		UpdatedAt time.Time `json:"UpdatedAt"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return time.Time{}
	}
	return metadata.UpdatedAt
}

type execRunner struct {
	timeout time.Duration
}

func (r execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	timeout := r.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err == nil {
		return out, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return out, fmt.Errorf("%s: %w", name, ctxErr)
	}
	if msg := strings.TrimSpace(stderr.String()); msg != "" {
		return out, fmt.Errorf("%s: %w: %s", name, err, msg)
	}
	return out, fmt.Errorf("%s: %w", name, err)
}
