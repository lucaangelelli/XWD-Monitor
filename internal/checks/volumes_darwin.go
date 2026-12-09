package checks

import (
	"fmt"

	"golang.org/x/sys/unix"

	"xwdmonitor/internal/report"
)

// Collect returns the network volumes mounted now (SMB shares of a NAS, NFS, FUSE). macOS
// mounts them from the Finder or a login item, not from /etc/fstab: the hub expects the ones it
// has seen mounted.
func (v *Volumes) Collect() ([]report.Volume, error) {
	// MNT_NOWAIT: the list comes from the kernel cache and does not touch a hung share.
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, fmt.Errorf("volumi: %w", err)
	}
	buf := make([]unix.Statfs_t, n)
	if n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT); err != nil {
		return nil, fmt.Errorf("volumi: %w", err)
	}
	var list []report.Volume
	for _, st := range buf[:n] {
		fstype := unix.ByteSliceToString(st.Fstypename[:])
		if !networkFS(fstype) {
			continue
		}
		vol := report.Volume{
			Mount:   unix.ByteSliceToString(st.Mntonname[:]),
			FSType:  fstype,
			Source:  cleanSource(unix.ByteSliceToString(st.Mntfromname[:])),
			Mounted: true,
		}
		vol.Total, vol.Free, vol.Responding, vol.Unchecked = v.probe(vol.Mount)
		if vol.Unchecked {
			// Sizes as last known by the kernel.
			bs := uint64(st.Bsize)
			vol.Total, vol.Free = uint64(st.Blocks)*bs, uint64(st.Bavail)*bs
		}
		list = append(list, vol)
	}
	return list, nil
}
