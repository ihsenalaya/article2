package loader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/cgroupmap"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"golang.org/x/sys/unix"
)

// Each generation holds metadata-only descriptors for its existing regular
// files. Live descriptors keep inode storage stable across a rename. Cookies
// are unique within this agent's private map and are never inode numbers.
type fileBindings struct {
	uid        string
	generation int64
	fds        map[string]int
	actions    map[bpfobjs.AgentFileIdKey]bpfobjs.AgentRuleAction
}

func (a *Agent) releaseFiles(id uint64) {
	if pins := a.filePins[id]; pins != nil {
		for _, fd := range pins.fds {
			_ = unix.Close(fd)
		}
		delete(a.filePins, id)
	}
}

// Read only the leaf's process list, then recheck both membership and the
// directory identity. All paths are resolved relative to the workload root.
func leafRoot(leaf string, id uint64) (int, error) {
	if seen, err := cgroupmap.CgroupID(leaf); err != nil || seen != id {
		return -1, errors.New("changed cgroup directory")
	}
	procs := filepath.Join(leaf, "cgroup.procs")
	data, err := os.ReadFile(procs)
	if err != nil {
		return -1, err
	}
	for _, pid := range strings.Fields(string(data)) {
		n, err := strconv.Atoi(pid)
		if err != nil || n < 1 || strconv.Itoa(n) != pid {
			continue
		}
		fd, err := unix.Open(filepath.Join("/proc", pid, "root"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return -1, err
		}
		check, err := os.ReadFile(procs)
		seen, e := cgroupmap.CgroupID(leaf)
		if err == nil && e == nil && seen == id {
			for _, p := range strings.Fields(string(check)) {
				if p == pid {
					return fd, nil
				}
			}
		}
		unix.Close(fd)
	}
	if len(strings.Fields(string(data))) == 0 {
		return -1, nil
	}
	return -1, errors.New("no stable process in leaf")
}

func (a *Agent) inodeID(fd int) (uint64, error) {
	var cookie bpfobjs.AgentInodeCookie
	key := uint32(fd)
	if err := a.maps.FileIds.Lookup(key, &cookie); err == nil {
		return cookie.Id, nil
	} else if !errors.Is(err, ebpf.ErrKeyNotExist) {
		return 0, err
	}
	a.nextCookie++
	if a.nextCookie == 0 {
		return 0, errors.New("file identity space exhausted")
	}
	cookie.Id = a.nextCookie
	if err := a.maps.FileIds.Update(key, cookie, ebpf.UpdateNoExist); err != nil {
		return 0, err
	}
	return cookie.Id, nil
}

func (a *Agent) bindFiles(p *policy.Plan) (*fileBindings, error) {
	id := p.CgroupID
	if a.mode != lsmdetect.ModeEnforce || p.Config.EnforcementMode == 0 || p.LeafPath == "" || len(p.FileRules) == 0 {
		a.releaseFiles(id)
		return &fileBindings{}, nil
	}
	if a.filePins == nil {
		a.filePins = make(map[uint64]*fileBindings)
	}
	pins := a.filePins[id]
	if pins == nil || pins.uid != p.PolicyUID || pins.generation != p.Generation || p.PolicyUID == "" {
		a.releaseFiles(id)
		pins = &fileBindings{uid: p.PolicyUID, generation: p.Generation, fds: make(map[string]int), actions: make(map[bpfobjs.AgentFileIdKey]bpfobjs.AgentRuleAction)}
		a.filePins[id] = pins
	}
	root := -1
	defer func() {
		if root >= 0 {
			unix.Close(root)
		}
	}()
	for _, r := range p.FileRules {
		name := r.Path
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || strings.HasPrefix(name, "/dev/") || strings.HasPrefix(name, "/sys/") || strings.HasPrefix(name, "/proc/") {
			continue
		}
		fd, exists := pins.fds[name]
		if !exists {
			if root < 0 {
				var err error
				root, err = leafRoot(p.LeafPath, id)
				if err != nil {
					return nil, err
				}
				if root < 0 {
					break
				} // empty leaf, retry on the next reconciliation
			}
			var err error
			fd, err = unix.Openat2(root, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS})
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("open file metadata: %w", err)
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				unix.Close(fd)
				return nil, err
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG {
				unix.Close(fd)
				continue
			}
			pins.fds[name] = fd
		}
		cookie, err := a.inodeID(fd)
		if err != nil {
			return nil, fmt.Errorf("bind file metadata: %w", err)
		}
		k := bpfobjs.AgentFileIdKey{CgroupId: id, Id: cookie}
		// Any explicit denial for this object takes precedence.
		if old, ok := pins.actions[k]; !ok || old.Allow != 0 {
			pins.actions[k] = bpfobjs.AgentRuleAction{Allow: boolToU8(r.Allow)}
		}
	}
	return pins, nil
}
