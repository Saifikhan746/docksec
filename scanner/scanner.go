package scanner

import (
	"context"
	"fmt"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
)

type Result struct {
	ID    string
	Risks []string
}

func ScanAll(ctx context.Context, cli *client.Client) ([]Result, error) {
	containers, err := cli.ContainerList(
		ctx,
		container.ListOptions{
			All: false,
		},
	)
	if err != nil {
		return nil, err
	}

	var results []Result

	for _, c := range containers {
		inspect, err := cli.ContainerInspect(ctx, c.ID)
		if err != nil {
			continue
		}

		r := Result{ID: c.ID[:12]}

		// Privileged
		if inspect.HostConfig.Privileged {
			r.Risks = append(r.Risks, "CRITICAL: Privileged Container")
		}

		// Docker socket
		for _, m := range inspect.Mounts {
			if m.Source == "/var/run/docker.sock" {
				r.Risks = append(r.Risks, "CRITICAL: Docker socket mounted")
			}
		}

		// Host network
		if string(inspect.HostConfig.NetworkMode) == "host" {
			r.Risks = append(r.Risks, "HIGH: Host network mode detected")
		}

		// Root user
		if inspect.Config.User == "" {
			r.Risks = append(r.Risks, "HIGH: Container running as root")
		}

		// Capabilities
		for _, cap := range inspect.HostConfig.CapAdd {
			if cap == "SYS_ADMIN" {
				r.Risks = append(r.Risks, "HIGH: SYS_ADMIN capability detected")
			}
		}

		results = append(results, r)
	}

	return results, nil
}

func (r Result) String() string {
	if len(r.Risks) == 0 {
		return fmt.Sprintf("%s: ✅ Safe (No risks found)", r.ID)
	}

	out := fmt.Sprintf("%s:\n", r.ID)
	for _, risk := range r.Risks {
		out += "  - " + risk + "\n"
	}
	return out
}
