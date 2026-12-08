package runtimeenv

import (
	"errors"
	"testing"
)

type fakeSources struct {
	env   map[string]string
	files map[string]string
	goos  string
}

func (f fakeSources) Getenv(key string) string {
	return f.env[key]
}

func (f fakeSources) Exists(path string) bool {
	_, ok := f.files[path]
	return ok
}

func (f fakeSources) ReadFile(path string) ([]byte, error) {
	value, ok := f.files[path]
	if !ok {
		return nil, errors.New("no existe")
	}
	return []byte(value), nil
}

func (f fakeSources) GOOS() string {
	if f.goos == "" {
		return "linux"
	}
	return f.goos
}

func TestDetectFixturesFuerzaHost(t *testing.T) {
	src := fakeSources{files: map[string]string{"/.dockerenv": ""}}
	if got := Detect(src); got.Kind != KindContainer {
		t.Fatalf("la fuente simula un contenedor: %+v", got)
	}
	if got := ForceHost(Detect(src)); got != (Environment{Kind: KindHost}) {
		t.Fatalf("ForceHost() = %+v, quiero host", got)
	}
}

func TestDetectNilDevuelveHost(t *testing.T) {
	if got := Detect(nil); got != (Environment{Kind: KindHost}) {
		t.Fatalf("Detect(nil) = %+v, quiero host", got)
	}
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name string
		src  fakeSources
		want Environment
	}{
		{
			name: "podman por variable",
			src:  fakeSources{env: map[string]string{"container": "podman"}},
			want: Environment{Kind: KindContainer, Runtime: RuntimePodman},
		},
		{
			name: "podman por marcador",
			src:  fakeSources{files: map[string]string{"/run/.containerenv": ""}},
			want: Environment{Kind: KindContainer, Runtime: RuntimePodman},
		},
		{
			name: "docker por marcador",
			src:  fakeSources{files: map[string]string{"/.dockerenv": ""}},
			want: Environment{Kind: KindContainer, Runtime: RuntimeDocker},
		},
		{
			name: "docker por cgroup",
			src: fakeSources{files: map[string]string{
				"/proc/1/cgroup": "0::/docker/abc123",
			}},
			want: Environment{Kind: KindContainer, Runtime: RuntimeDocker},
		},
		{
			name: "contenedor generico",
			src:  fakeSources{env: map[string]string{"container": "1"}},
			want: Environment{Kind: KindContainer},
		},
		{
			name: "docker por variable",
			src:  fakeSources{env: map[string]string{"container": "docker"}},
			want: Environment{Kind: KindContainer, Runtime: RuntimeDocker},
		},
		{
			name: "contenedor containerd por cgroup",
			src:  fakeSources{files: map[string]string{"/proc/1/cgroup": "0::/containerd/abc"}},
			want: Environment{Kind: KindContainer},
		},
		{
			name: "host con montajes de docker sigue siendo host",
			src: fakeSources{files: map[string]string{
				"/proc/self/mountinfo": "overlay /var/lib/docker/overlay2/abc / rw\nlxcfs /var/lib/lxcfs fuse.lxcfs rw",
			}},
			want: Environment{Kind: KindHost},
		},
		{
			name: "contenedor kubepods por cgroup",
			src: fakeSources{files: map[string]string{
				"/proc/self/cgroup": "0::/kubepods/burstable/pod123/abc",
			}},
			want: Environment{Kind: KindContainer},
		},
		{
			name: "host linux",
			src:  fakeSources{},
			want: Environment{Kind: KindHost},
		},
		{
			name: "host windows",
			src:  fakeSources{goos: "windows"},
			want: Environment{Kind: KindHost},
		},
		{
			name: "entorno desconocido",
			src:  fakeSources{goos: "darwin"},
			want: Environment{Kind: KindUnknown},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Detect(tc.src); got != tc.want {
				t.Fatalf("Detect() = %+v, quiero %+v", got, tc.want)
			}
		})
	}
}
