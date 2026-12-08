package metrics

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"xwdmonitor/internal/report"
)

// File system reali da controllare: tutto il resto (tmpfs, proc, overlay, ...) si ignora.
var realFS = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
	"zfs": true, "f2fs": true, "jfs": true, "reiserfs": true, "vfat": true,
}

func collectPlatform(r *report.Report) []error {
	var errs []error
	r.Host.Platform = osRelease()
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		r.Host.Kernel = unix.ByteSliceToString(u.Release[:])
	}
	for _, f := range []func(*report.Report) error{bootTime, loadAvg, memInfo, disks} {
		if err := f(r); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func osRelease() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return "Linux"
}

func bootTime(r *report.Report) error {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return fmt.Errorf("uptime: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return fmt.Errorf("uptime: formato sconosciuto")
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return fmt.Errorf("uptime: %w", err)
	}
	r.Host.BootTime = time.Now().Add(-time.Duration(secs * float64(time.Second))).UTC().Truncate(time.Second)
	return nil
}

func loadAvg(r *report.Report) error {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return fmt.Errorf("carico: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return fmt.Errorf("carico: formato sconosciuto")
	}
	r.CPU.Load1, _ = strconv.ParseFloat(fields[0], 64)
	r.CPU.Load5, _ = strconv.ParseFloat(fields[1], 64)
	r.CPU.Load15, _ = strconv.ParseFloat(fields[2], 64)
	return nil
}

func memInfo(r *report.Report) error {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return fmt.Errorf("memoria: %w", err)
	}
	defer f.Close()
	values := map[string]uint64{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		key, rest, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err == nil {
			values[key] = kb * 1024
		}
	}
	r.Memory.Total = values["MemTotal"]
	r.Memory.Available = values["MemAvailable"]
	r.Memory.SwapTotal = values["SwapTotal"]
	if values["SwapTotal"] >= values["SwapFree"] {
		r.Memory.SwapUsed = values["SwapTotal"] - values["SwapFree"]
	}
	if r.Memory.Total == 0 {
		return fmt.Errorf("memoria: MemTotal mancante")
	}
	return nil
}

func disks(r *report.Report) error {
	data, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return fmt.Errorf("dischi: %w", err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !realFS[fields[2]] {
			continue
		}
		device, mount := unescape(fields[0]), unescape(fields[1])
		if seen[device] {
			continue // stesso dispositivo montato più volte (bind mount)
		}
		var st unix.Statfs_t
		if unix.Statfs(mount, &st) != nil || st.Blocks == 0 {
			continue
		}
		seen[device] = true
		bs := uint64(st.Frsize)
		if bs == 0 {
			bs = uint64(st.Bsize)
		}
		r.Disks = append(r.Disks, report.Disk{
			Mount:  mount,
			Device: device,
			FSType: fields[2],
			Total:  st.Blocks * bs,
			Used:   (st.Blocks - st.Bfree) * bs,
			Free:   st.Bavail * bs,
		})
	}
	return nil
}

// unescape decodifica gli spazi e i caratteri speciali che /proc/mounts scrive in ottale (\040).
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
