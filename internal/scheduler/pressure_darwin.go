//go:build darwin

package scheduler

import (
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type darwinPressureMonitor struct {
	level         atomic.Uint32
	pageoutsDelta atomic.Uint64
	lastPageouts  uint64
	stopCh        chan struct{}
}

func NewOSPressureMonitor() PressureMonitor {
	m := &darwinPressureMonitor{
		stopCh: make(chan struct{}),
	}
	m.level.Store(uint32(PressureNormal))
	m.lastPageouts = readDarwinPageouts()
	m.sample()
	go m.loop()
	return m
}

func (m *darwinPressureMonitor) loop() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.sample()
		}
	}
}

func (m *darwinPressureMonitor) sample() {
	if lvl, err := unix.SysctlUint32("kern.memorystatus_vm_pressure_level"); err == nil {
		switch {
		case lvl >= 4:
			m.level.Store(uint32(PressureCritical))
		case lvl >= 2:
			m.level.Store(uint32(PressureWarn))
		default:
			m.level.Store(uint32(PressureNormal))
		}
	}
	cur := readDarwinPageouts()
	if cur >= m.lastPageouts {
		m.pageoutsDelta.Store(cur - m.lastPageouts)
	}
	m.lastPageouts = cur
}

func readDarwinPageouts() uint64 {
	out, err := exec.Command("vm_stat").Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "Pageouts:") {
			fields := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), "."))
			if len(fields) >= 2 {
				if v, err := strconv.ParseUint(fields[len(fields)-1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

func (m *darwinPressureMonitor) Current() (PressureLevel, uint64) {
	return PressureLevel(m.level.Load()), m.pageoutsDelta.Load()
}

func (m *darwinPressureMonitor) Close() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
}
