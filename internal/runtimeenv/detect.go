// Package runtimeenv detecta si el proceso corre en un host o en un contenedor
// y, cuando es posible, el runtime que lo aloja.
package runtimeenv

import (
	"os"
	"runtime"
	"strings"
)

// Tipos de entorno y runtimes reconocidos.
const (
	KindHost      = "host"
	KindContainer = "container"
	KindUnknown   = "unknown"

	RuntimePodman    = "podman"
	RuntimeDocker    = "docker"
	RuntimeContainer = "container"
)

// Environment es el entorno de ejecución detectado.
type Environment struct {
	Kind    string
	Runtime string
}

// Sources abstrae el sistema para poder inyectar evidencia en pruebas.
type Sources interface {
	Getenv(key string) string
	Exists(path string) bool
	ReadFile(path string) ([]byte, error)
	GOOS() string
}

// Detect resuelve el entorno a partir del entorno y los marcadores del sistema.
func Detect(src Sources) Environment {
	if src == nil {
		return Environment{Kind: KindHost}
	}
	if value := strings.TrimSpace(src.Getenv("container")); value != "" {
		return Environment{Kind: KindContainer, Runtime: runtimeFromContainerEnv(value)}
	}
	if src.Exists("/run/.containerenv") {
		return Environment{Kind: KindContainer, Runtime: RuntimePodman}
	}
	if src.Exists("/.dockerenv") {
		return Environment{Kind: KindContainer, Runtime: RuntimeDocker}
	}
	if env, ok := detectFromProc(src); ok {
		return env
	}
	switch strings.ToLower(strings.TrimSpace(src.GOOS())) {
	case "linux", "windows":
		return Environment{Kind: KindHost}
	default:
		return Environment{Kind: KindUnknown}
	}
}

// ForceHost fija el entorno de una ejecución con fixtures.
func ForceHost(Environment) Environment {
	return Environment{Kind: KindHost}
}

func runtimeFromContainerEnv(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case RuntimePodman:
		return RuntimePodman
	case RuntimeDocker:
		return RuntimeDocker
	default:
		return ""
	}
}

// detectFromProc solo confía en los cgroups del proceso raíz para no
// confundir un host con montajes de docker/podman con un contenedor.
func detectFromProc(src Sources) (Environment, bool) {
	for _, path := range []string{"/proc/1/cgroup", "/proc/self/cgroup"} {
		data, err := src.ReadFile(path)
		if err != nil {
			continue
		}
		if env, ok := environmentFromText(string(data)); ok {
			return env, true
		}
	}
	return Environment{}, false
}

func environmentFromText(text string) (Environment, bool) {
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "podman"), strings.Contains(lower, "libpod"):
		return Environment{Kind: KindContainer, Runtime: RuntimePodman}, true
	case strings.Contains(lower, "docker"):
		return Environment{Kind: KindContainer, Runtime: RuntimeDocker}, true
	case strings.Contains(lower, "containerd"), strings.Contains(lower, "kubepods"),
		strings.Contains(lower, "lxc"), strings.Contains(lower, "container"):
		return Environment{Kind: KindContainer}, true
	default:
		return Environment{}, false
	}
}

// Label devuelve la etiqueta visible del entorno.
func (e Environment) Label() string {
	switch e.Kind {
	case KindContainer:
		return ContainerLabel(e.Runtime)
	case KindUnknown:
		return "desconocido"
	default:
		return "host"
	}
}

// LabelRuntime etiqueta el runtime donde corre el proceso (vacío = host).
func LabelRuntime(runtime string) string {
	runtime = strings.ToLower(strings.TrimSpace(runtime))
	if runtime == "" || runtime == "host" {
		return "host"
	}
	return ContainerLabel(runtime)
}

// ContainerLabel describe un contenedor y su runtime.
func ContainerLabel(runtime string) string {
	runtime = strings.ToLower(strings.TrimSpace(runtime))
	if runtime == "" || runtime == RuntimeContainer {
		return "contenedor"
	}
	return "contenedor " + runtime
}

type osSources struct{}

// OS devuelve las fuentes reales del sistema.
func OS() Sources {
	return osSources{}
}

func (osSources) Getenv(key string) string {
	return os.Getenv(key)
}

func (osSources) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (osSources) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (osSources) GOOS() string {
	return runtime.GOOS
}
