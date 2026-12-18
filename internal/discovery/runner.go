package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// DefaultTimeout es el límite por comando del descubrimiento. La demo no debe
// quedarse colgada si systemctl, podman o ss no responden.
const DefaultTimeout = 5 * time.Second

// Runner abstrae la ejecución de comandos para que los tests usen fixtures de
// texto sin tocar la máquina.
type Runner interface {
	// Run devuelve stdout aunque el comando termine con error (por ejemplo
	// dpkg-query -S cuando alguna de las rutas no pertenece a un paquete).
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// retryTimeoutRunner reintenta una vez los comandos que agotan su timeout.
type retryTimeoutRunner struct {
	runner Runner
}

func (r retryTimeoutRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := r.runner.Run(ctx, name, args...)
	if err == nil || ctx.Err() != nil || !isTimeoutError(err) {
		return out, err
	}
	return r.runner.Run(ctx, name, args...)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

// ExecRunner ejecuta comandos reales con un timeout por invocación.
type ExecRunner struct {
	Timeout time.Duration
}

// Run implementa Runner.
func (r ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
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
		return out, fmt.Errorf("discovery: %s: %w", name, ctxErr)
	}

	msg := strings.TrimSpace(stderr.String())
	if msg != "" {
		return out, fmt.Errorf("discovery: %s: %w: %s", name, err, msg)
	}
	return out, fmt.Errorf("discovery: %s: %w", name, err)
}
