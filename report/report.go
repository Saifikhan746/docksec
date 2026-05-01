package report

import (
	"encoding/json"
	"fmt"
	"os"
)

type Severity string

const (
	Critical Severity = "CRITICAL"
	High     Severity = "HIGH"
	Medium   Severity = "MEDIUM"
	Low      Severity = "LOW"
)

type ContainerReport struct {
	ID    string   `json:"id"`
	Risks []string `json:"risks"`
	Score int      `json:"score"`
}

type Report struct {
	Total      int               `json:"total"`
	Critical   int               `json:"critical"`
	High       int               `json:"high"`
	Medium     int               `json:"medium"`
	Low        int               `json:"low"`
	Containers []ContainerReport `json:"containers"`
}

// Build aggregates container scan results into a full report
func Build(containerReports []ContainerReport) Report {
	r := Report{
		Total:      len(containerReports),
		Containers: containerReports,
	}

	for _, c := range containerReports {
		switch {
		case c.Score >= 8:
			r.Critical++
		case c.Score >= 5:
			r.High++
		case c.Score >= 3:
			r.Medium++
		default:
			r.Low++
		}
	}

	return r
}

// Print outputs a human-readable security report
func (r Report) Print() {
	fmt.Println("\n===================================")
	fmt.Println(" Docker Security Scan Report")
	fmt.Println("===================================")

	fmt.Printf("Total Containers: %d\n", r.Total)
	fmt.Printf("CRITICAL: %d | HIGH: %d | MEDIUM: %d | LOW: %d\n\n",
		r.Critical, r.High, r.Medium, r.Low)

	for _, c := range r.Containers {
		fmt.Printf("Container ID: %s\n", c.ID)
		fmt.Printf("Security Score: %d / 10\n", c.Score)

		if len(c.Risks) == 0 {
			fmt.Println("  ✔ No risks detected")
		} else {
			for _, risk := range c.Risks {
				fmt.Println("  -", risk)
			}
		}

		fmt.Println("-----------------------------------")
	}
}

// SaveJSON exports report to a JSON file
func (r Report) SaveJSON(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}
