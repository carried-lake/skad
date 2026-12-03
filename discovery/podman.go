package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Container es un contenedor en ejecución según `podman ps`.
type Container struct {
	Name  string
	Image string
	Repo  string
	Tag   string
	State string
	Ports []int
}

type containerJSON struct {
	Names []string `json:"Names"`
	Image string   `json:"Image"`
	State string   `json:"State"`
	Ports []struct {
		HostPort int `json:"HostPort"`
	} `json:"Ports"`
}

// splitImage separa repositorio y tag. Descarta el digest y asume "latest"
// cuando la imagen no declara tag.
func splitImage(image string) (repo, tag string) {
	if i := strings.IndexByte(image, '@'); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndexByte(image, ':'); i >= 0 && !strings.Contains(image[i+1:], "/") {
		return image[:i], image[i+1:]
	}
	return image, "latest"
}

// repoBase devuelve el último segmento del repositorio, que es el nombre que
// usa el mapping ("docker.io/library/mysql" → "mysql").
func repoBase(repo string) string {
	if i := strings.LastIndexByte(repo, '/'); i >= 0 {
		return repo[i+1:]
	}
	return repo
}

// parseContainers lee `podman ps --format json`.
func parseContainers(data []byte) ([]Container, error) {
	var raw []containerJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("discovery: decodificar podman ps: %w", err)
	}

	containers := make([]Container, 0, len(raw))
	for _, item := range raw {
		if len(item.Names) == 0 || item.Names[0] == "" {
			continue
		}
		repo, tag := splitImage(item.Image)

		ports := make([]int, 0, len(item.Ports))
		seen := make(map[int]bool)
		for _, port := range item.Ports {
			if port.HostPort <= 0 || seen[port.HostPort] {
				continue
			}
			seen[port.HostPort] = true
			ports = append(ports, port.HostPort)
		}
		sort.Ints(ports)

		containers = append(containers, Container{
			Name:  item.Names[0],
			Image: item.Image,
			Repo:  repo,
			Tag:   tag,
			State: item.State,
			Ports: ports,
		})
	}
	return containers, nil
}

func listContainers(ctx context.Context, runner Runner) ([]Container, error) {
	out, err := runner.Run(ctx, "podman", "ps", "--format", "json")
	if err != nil {
		return nil, fmt.Errorf("discovery: listar contenedores: %w", err)
	}
	return parseContainers(out)
}
