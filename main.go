package main

import (
	"context"
	"fmt"

	"github.com/docker/docker/client"

	"docker-sdk/scanner"
	"docker-sdk/report"
)

func main() {
	ctx := context.Background()

	// Create Docker client
	cli, err := client.NewClientWithOpts(
		client.FromEnv,
		client.WithAPIVersionNegotiation(),
	)
	if err != nil {
		panic(err)
	}

	// Step 1: Run scanner
	scannedResults, err := scanner.ScanAll(ctx, cli)
	if err != nil {
		panic(err)
	}

	// Step 2: Convert scanner output → report input format
	var containerReports []report.ContainerReport

	for _, r := range scannedResults {
		containerReports = append(containerReports, report.ContainerReport{
			ID:    r.ID,
			Risks: r.Risks,
			Score: calculateScore(r.Risks),
		})
	}

	// Step 3: Build final report
	finalReport := report.Build(containerReports)

	// Step 4: Print report
	finalReport.Print()

	// Step 5 (optional): Save JSON report
	err = finalReport.SaveJSON("security-report.json")
	if err != nil {
		fmt.Println("Failed to save JSON:", err)
	}
}

// Simple scoring engine
func calculateScore(risks []string) int {
	score := 0

	for _, r := range risks {
		switch {
		case contains(r, "Privileged"):
			score += 5
		case contains(r, "docker socket"):
			score += 5
		case contains(r, "SYS_ADMIN"):
			score += 4
		case contains(r, "Host network"):
			score += 4
		case contains(r, "root"):
			score += 2
		default:
			score += 1
		}
	}

	// Cap score at 10
	if score > 10 {
		score = 10
	}

	return score
}

// helper function
func contains(text, sub string) bool {
	return len(text) >= len(sub) && (text == sub || containsSimple(text, sub))
}

// simple substring check (no strings package used intentionally)
func containsSimple(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
