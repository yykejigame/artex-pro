package server

import (
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

// Host resource metrics for the dashboard (local custom). gopsutil is the
// standard pure-Go collector (pinned dependency); sampling is cheap and
// cached for one second so dashboard polling cannot hammer the host.

var (
	hmMu   sync.Mutex
	hmLast map[string]any
	hmAt   time.Time
)

// GET /api/host/metrics — hostname, uptime, cpu/mem/disk utilization.
func (s *Server) hostMetrics(w http.ResponseWriter, r *http.Request) {
	hmMu.Lock()
	defer hmMu.Unlock()
	if hmLast != nil && time.Since(hmAt) < time.Second {
		writeJSON(w, 200, hmLast)
		return
	}
	out := map[string]any{}
	if hi, err := host.Info(); err == nil {
		out["hostname"] = hi.Hostname
		out["platform"] = hi.Platform + " " + hi.PlatformVersion
		out["uptime_seconds"] = hi.Uptime
	}
	if pct, err := cpu.Percent(200*time.Millisecond, false); err == nil && len(pct) > 0 {
		out["cpu_percent"] = pct[0]
		out["cpu_cores"], _ = cpu.Counts(false)
	}
	if vm, err := mem.VirtualMemory(); err == nil {
		out["mem_total"] = vm.Total
		out["mem_used"] = vm.Total - vm.Available
		out["mem_percent"] = vm.UsedPercent
	}
	if du, err := disk.Usage(s.m.dir); err == nil {
		out["disk_path"] = filepath.Clean(s.m.dir)
		out["disk_total"] = du.Total
		out["disk_used"] = du.Used
		out["disk_percent"] = du.UsedPercent
	}
	out["ts"] = time.Now().Unix()
	hmLast, hmAt = out, time.Now()
	writeJSON(w, 200, out)
}
