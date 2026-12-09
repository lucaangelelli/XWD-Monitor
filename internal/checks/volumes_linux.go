package checks

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"xwdmonitor/internal/report"
)

// Collect returns the network and FUSE volumes: those declared in /etc/fstab (mounted or not)
// and those currently mounted.
func (v *Volumes) Collect() ([]report.Volume, error) {
	mounts, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return nil, fmt.Errorf("volumi: %w", err)
	}
	var list []report.Volume
	index := map[string]int{}
	add := func(vol report.Volume) *report.Volume {
		if i, ok := index[vol.Mount]; ok {
			return &list[i]
		}
		index[vol.Mount] = len(list)
		list = append(list, vol)
		return &list[len(list)-1]
	}

	// fstab first: a declared volume that is missing from /proc/self/mounts is the problem to report.
	if fstab, err := os.ReadFile("/etc/fstab"); err == nil {
		for _, line := range strings.Split(string(fstab), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || strings.HasPrefix(f[0], "#") || f[1] == "none" || !fstabNetwork(f[0], f[2]) {
				continue
			}
			if len(f) >= 4 && hasOption(f[3], "noauto") {
				continue
			}
			add(report.Volume{Mount: unescape(f[1]), FSType: f[2], Source: cleanSource(unescape(f[0])), Declared: true})
		}
	}

	for _, line := range strings.Split(string(mounts), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !networkFS(f[2]) || f[2] == "fuse.gvfsd-fuse" || f[2] == "fusectl" {
			continue
		}
		vol := add(report.Volume{Mount: unescape(f[1]), FSType: f[2], Source: cleanSource(unescape(f[0]))})
		vol.Mounted = true
		vol.FSType = f[2]
	}

	for i := range list {
		if list[i].Mounted {
			list[i].Total, list[i].Free, list[i].Responding, list[i].Unchecked = v.probe(list[i].Mount)
		}
	}
	return list, nil
}

// fstabNetwork recognizes network and FUSE entries, including the old "s3fs#bucket" form.
func fstabNetwork(source, fstype string) bool {
	return networkFS(fstype) || strings.HasPrefix(source, "s3fs#")
}

func hasOption(opts, name string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == name {
			return true
		}
	}
	return false
}

// unescape decodes the octal escapes of fstab and /proc/mounts (\040 = space).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
