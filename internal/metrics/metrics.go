// Package metrics raccoglie lo stato della macchina. La parte che dipende dal sistema sta in
// metrics_linux.go e metrics_darwin.go.
package metrics

import (
	"os"
	"runtime"
	"time"

	"xwdmonitor/internal/report"
)

// Collect legge le metriche della macchina. Le metriche che non si riescono a leggere finiscono
// in Report.Errors: il report parte lo stesso con quello che c'è.
func Collect(version string) *report.Report {
	r := &report.Report{
		Agent: version,
		Time:  time.Now().UTC(),
	}
	r.Host.Hostname, _ = os.Hostname()
	r.Host.OS = runtime.GOOS
	r.Host.Arch = runtime.GOARCH
	r.CPU.Cores = runtime.NumCPU()
	for _, err := range collectPlatform(r) {
		r.Errors = append(r.Errors, err.Error())
	}
	return r
}
