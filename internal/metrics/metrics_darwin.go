package metrics

import (
	"encoding/binary"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"xwdmonitor/internal/report"
)

func collectPlatform(r *report.Report) []error {
	var errs []error
	r.Host.Platform = "macOS"
	if v, err := unix.Sysctl("kern.osproductversion"); err == nil {
		r.Host.Platform += " " + v
	}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		r.Host.Kernel = unix.ByteSliceToString(u.Release[:])
	}
	for _, f := range []func(*report.Report) error{bootTime, loadAvg, memory, swap, disks} {
		if err := f(r); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func bootTime(r *report.Report) error {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return fmt.Errorf("uptime: %w", err)
	}
	r.Host.BootTime = time.Unix(tv.Unix()).UTC()
	return nil
}

// vm.loadavg è una struct loadavg { fixpt_t ldavg[3]; long fscale; }: 3 uint32, 4 byte di
// allineamento, poi un int64.
func loadAvg(r *report.Report) error {
	b, err := unix.SysctlRaw("vm.loadavg")
	if err != nil || len(b) < 24 {
		return fmt.Errorf("carico: %v", err)
	}
	le := binary.LittleEndian
	scale := float64(le.Uint64(b[16:24]))
	if scale == 0 {
		return fmt.Errorf("carico: fscale nullo")
	}
	r.CPU.Load1 = float64(le.Uint32(b[0:4])) / scale
	r.CPU.Load5 = float64(le.Uint32(b[4:8])) / scale
	r.CPU.Load15 = float64(le.Uint32(b[8:12])) / scale
	return nil
}

var vmStatLine = regexp.MustCompile(`^(.+):\s+(\d+)\.?$`)
var vmStatPage = regexp.MustCompile(`page size of (\d+) bytes`)

// La memoria disponibile su macOS si legge da vm_stat (programma di sistema, sempre presente):
// pagine libere + inattive + speculative, come fa Monitoraggio Attività.
func memory(r *report.Report) error {
	total, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return fmt.Errorf("memoria: %w", err)
	}
	r.Memory.Total = total
	out, err := exec.Command("/usr/bin/vm_stat").Output()
	if err != nil {
		return fmt.Errorf("memoria: vm_stat: %w", err)
	}
	pageSize := uint64(4096)
	pages := map[string]uint64{}
	for _, line := range strings.Split(string(out), "\n") {
		if m := vmStatPage.FindStringSubmatch(line); m != nil {
			pageSize, _ = strconv.ParseUint(m[1], 10, 64)
			continue
		}
		if m := vmStatLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			pages[m[1]], _ = strconv.ParseUint(m[2], 10, 64)
		}
	}
	available := (pages["Pages free"] + pages["Pages inactive"] + pages["Pages speculative"]) * pageSize
	r.Memory.Available = min(available, total)
	return nil
}

// vm.swapusage è una struct xsw_usage { uint64 total, avail, used; ... }.
func swap(r *report.Report) error {
	b, err := unix.SysctlRaw("vm.swapusage")
	if err != nil || len(b) < 24 {
		return fmt.Errorf("swap: %v", err)
	}
	le := binary.LittleEndian
	r.Memory.SwapTotal = le.Uint64(b[0:8])
	r.Memory.SwapUsed = le.Uint64(b[16:24])
	return nil
}

// Su APFS i volumi di sistema (/System/Volumes/...) stanno nello stesso contenitore di "/":
// si controlla "/" e i dischi esterni in /Volumes. Used è calcolato come Total-Free perché su
// APFS lo spazio usato del singolo volume non dice quanto è pieno il contenitore.
func disks(r *report.Report) error {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return fmt.Errorf("dischi: %w", err)
	}
	buf := make([]unix.Statfs_t, n)
	n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT)
	if err != nil {
		return fmt.Errorf("dischi: %w", err)
	}
	seen := map[string]bool{}
	for _, st := range buf[:n] {
		mount := unix.ByteSliceToString(st.Mntonname[:])
		device := unix.ByteSliceToString(st.Mntfromname[:])
		fstype := unix.ByteSliceToString(st.Fstypename[:])
		// MNT_DONTBROWSE: volumi nascosti dal Finder (Recovery, Preboot, ...).
		if st.Flags&unix.MNT_LOCAL == 0 || st.Flags&unix.MNT_DONTBROWSE != 0 || st.Blocks == 0 || seen[device] {
			continue
		}
		if mount != "/" && !strings.HasPrefix(mount, "/Volumes/") {
			continue
		}
		switch fstype {
		case "apfs", "hfs", "exfat", "msdos":
		default:
			continue
		}
		seen[device] = true
		bs := uint64(st.Bsize)
		total, free := st.Blocks*bs, st.Bavail*bs
		r.Disks = append(r.Disks, report.Disk{
			Mount:  mount,
			Device: device,
			FSType: fstype,
			Total:  total,
			Used:   total - min(free, total),
			Free:   free,
		})
	}
	return nil
}
