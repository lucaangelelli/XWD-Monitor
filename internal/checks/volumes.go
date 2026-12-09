package checks

import (
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// statfsTimeout: a stale network mount (s3fs that lost the bucket, NAS switched off) can block
// statfs for minutes, or forever.
const statfsTimeout = 5 * time.Second

// Volumes remembers the statfs calls still blocked from earlier reports, so a hung mount does
// not pile up one goroutine per minute.
type Volumes struct {
	mu      sync.Mutex
	pending map[string]bool
}

// probe returns size and free space of a mounted volume, and false if it does not answer in
// time (or is still blocked from an earlier call).
func (v *Volumes) probe(mount string) (total, free uint64, ok bool) {
	v.mu.Lock()
	if v.pending == nil {
		v.pending = map[string]bool{}
	}
	if v.pending[mount] {
		v.mu.Unlock()
		return 0, 0, false
	}
	v.pending[mount] = true
	v.mu.Unlock()

	type result struct {
		st  unix.Statfs_t
		err error
	}
	done := make(chan result, 1)
	go func() {
		var st unix.Statfs_t
		err := unix.Statfs(mount, &st)
		v.mu.Lock()
		delete(v.pending, mount)
		v.mu.Unlock()
		done <- result{st, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return 0, 0, false
		}
		bs := uint64(r.st.Bsize)
		return uint64(r.st.Blocks) * bs, uint64(r.st.Bavail) * bs, true
	case <-time.After(statfsTimeout):
		return 0, 0, false
	}
}
