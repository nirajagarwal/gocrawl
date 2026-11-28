//go:build !darwin

package scheduler

import (
	"os"
	"strconv"
	"strings"
)

type genericPressureMonitor struct{}

func NewOSPressureMonitor() PressureMonitor {
	return &genericPressureMonitor{}
}

func (m *genericPressureMonitor) Current() (PressureLevel, uint64) {
	// Read Linux PSI (/proc/pressure/memory) if available.
	data, err := os.ReadFile("/proc/pressure/memory")
	if err != nil {
		return PressureNormal, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "some ") {
			for _, part := range strings.Fields(line) {
				if strings.HasPrefix(part, "avg10=") {
					val, err := strconv.ParseFloat(strings.TrimPrefix(part, "avg10="), 64)
					if err == nil {
						if val >= 35.0 {
							return PressureCritical, 0
						}
						if val >= 10.0 {
							return PressureWarn, 0
						}
					}
				}
			}
		}
	}
	return PressureNormal, 0
}

func (m *genericPressureMonitor) Close() {}
