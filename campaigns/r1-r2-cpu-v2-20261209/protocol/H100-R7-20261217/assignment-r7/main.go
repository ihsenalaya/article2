package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const uuid = "[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}"
const image = "vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484"
const model = "bc3866abb6a2018c783cf7c09857a5e294e31e7d518eb0321013c76472917c6f"
const configRef = "sha256:0372147e2b3daa1baa5c6aa9b90ae5de2f926e25742650f91fa24dbca9cc645a"

type Args struct{ Phase, Namespace, Pod, UID, Node, Container, CA, Cert, Key, Kubelet, VM, UEID string }
type OCI struct {
	Status, ID, Bundle string
	PID                int
}
type Allocation struct {
	VM, UEID, GPU, Node, UID, Boot, Container, Cgroup, Name, PodSpecHash, Image, Model, RuntimeClass string
	PID                                                                                              int64
}
type Observation struct {
	Phase, Namespace, Pod, Node, UID, Boot, ContainerID, Container, RuntimeClass, Image, ImageID, CRIImage, PodSpecHash, GPU, PCI, CgroupPath, Cgroup, CheckpointSHA256, OCIConfigSHA256 string
	PID, RestartCount                                                                                                                                                                    int
	StartTicks                                                                                                                                                                           uint64
	ContainerDeviceObserved                                                                                                                                                              bool
}

func ok(b bool, x string) {
	if !b {
		panic(x)
	}
}
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func encode(x any) []byte    { v, e := json.Marshal(x); ok(e == nil, "encode"); return v }
func decode(raw []byte, x any) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int)
	walk = func(depth int) {
		ok(depth < 128, "JSON depth")
		t, e := d.Token()
		ok(e == nil, "JSON token")
		if t == json.Delim('{') || t == json.Delim('[') {
			keys := map[string]bool{}
			for d.More() {
				if t == json.Delim('{') {
					k, e := d.Token()
					name, valid := k.(string)
					ok(e == nil && valid && !keys[name], "duplicate JSON key")
					keys[name] = true
				}
				walk(depth + 1)
			}
			_, e = d.Token()
			ok(e == nil, "JSON end")
		}
	}
	walk(0)
	ok(json.Valid(raw), "invalid JSON")
	d = json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	ok(d.Decode(x) == nil, "JSON shape")
}
func match(pat, v string) bool { return regexp.MustCompile("^" + pat + "$").MatchString(v) }
func validGPU(s string) bool   { return match("GPU-"+uuid, s) }
func podView(raw []byte, p Args, h OCI) Observation {
	var doc struct {
		Metadata struct {
			Name, Namespace, UID string
			DeletionTimestamp    *string
		}
		Spec struct {
			RuntimeClassName, NodeName string
			Containers                 []struct {
				Name, Image string
				Resources   struct{ Limits map[string]string }
			}
			EphemeralContainers, InitContainers []any
		}
		Status struct {
			Phase             string
			ContainerStatuses []struct {
				Name, ContainerID, ImageID string
				RestartCount               int
				State                      map[string]any
			}
		}
	}
	decode(raw, &doc)
	m, s, st := doc.Metadata, doc.Spec, doc.Status
	ok(m.Name == p.Pod && m.Namespace == p.Namespace && m.UID == p.UID && m.DeletionTimestamp == nil && s.NodeName == p.Node, "API identity")
	ok(len(s.Containers) == 1 && len(s.EphemeralContainers) == 0 && len(s.InitContainers) == 0 && s.RuntimeClassName == "nvidia", "single NVIDIA application required")
	c := s.Containers[0]
	ok(c.Name == p.Container && c.Resources.Limits["nvidia.com/gpu"] == "1" && match("[^@[:space:]]+@sha256:[0-9a-f]{64}", c.Image), "require one GPU and pinned image")
	var generic map[string]any
	decode(raw, &generic)
	o := Observation{Phase: p.Phase, Namespace: p.Namespace, Pod: p.Pod, Node: p.Node, UID: p.UID, Container: p.Container, RuntimeClass: s.RuntimeClassName, Image: c.Image, PodSpecHash: digest(encode(generic["spec"]))}
	if p.Phase == "creating" {
		ok(h.Status == "creating" && h.PID > 1 && match("[a-f0-9]{64}", h.ID) && h.Bundle == "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/"+h.ID, "OCI creating state")
		ok(st.Phase == "Pending" && len(st.ContainerStatuses) <= 1, "late or ambiguous hook")
		if len(st.ContainerStatuses) == 1 {
			v := st.ContainerStatuses[0]
			ok(v.Name == p.Container && v.RestartCount == 0 && (v.ContainerID == "" || v.ContainerID == "containerd://"+h.ID) && v.State["running"] == nil && v.State["terminated"] == nil, "unexpected startup status")
		}
		o.ContainerID = h.ID
		o.PID = h.PID
	} else {
		ok(st.Phase == "Running" && len(st.ContainerStatuses) == 1, "one running status required")
		v := st.ContainerStatuses[0]
		ok(v.Name == p.Container && v.State["running"] != nil && len(v.State) == 1 && match("containerd://[a-f0-9]{64}", v.ContainerID) && imageOK(c.Image, v.ImageID), "API container or image mismatch")
		o.ContainerID = strings.TrimPrefix(v.ContainerID, "containerd://")
		o.ImageID = v.ImageID
		o.RestartCount = v.RestartCount
	}
	return o
}
func imageOK(expected, seen string) bool {
	d := strings.Split(expected, "@")[1]
	return seen == d || strings.HasSuffix(seen, "@"+d) || (expected == image && seen == configRef)
}
func ociCheck(raw []byte, p Args) {
	var doc struct{ Annotations map[string]string }
	decode(raw, &doc)
	a := doc.Annotations
	for k, v := range map[string]string{"sandbox-namespace": p.Namespace, "sandbox-name": p.Pod, "container-type": "container", "container-name": p.Container} {
		ok(a["io.kubernetes.cri."+k] == v, "OCI "+k)
	}
	if uid, exists := a["io.kubernetes.cri.sandbox-uid"]; exists {
		ok(uid == p.UID, "OCI UID")
	}
}
func checkpoint(raw []byte, p Args, gpu string) {
	var f struct {
		Data struct {
			PodDeviceEntries []struct {
				PodUID, ContainerName, ResourceName string
				DeviceIDs                           map[string][]string
			}
		}
	}
	decode(raw, &f)
	count := 0
	for _, e := range f.Data.PodDeviceEntries {
		if e.ResourceName != "nvidia.com/gpu" {
			continue
		}
		count++
		ok(e.PodUID == p.UID && e.ContainerName == p.Container, "foreign or stale allocation")
		ids := map[string]bool{}
		for _, ds := range e.DeviceIDs {
			for _, d := range ds {
				ids[d] = true
			}
		}
		ok(len(ids) == 1 && ids[gpu], "UID checkpoint GPU mismatch")
	}
	ok(count == 1, "missing or duplicate UID checkpoint")
}
func stat(p string) unix.Stat_t {
	var st unix.Stat_t
	ok(unix.Lstat(p, &st) == nil, "stat "+filepath.Base(p))
	return st
}
func device(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && unix.Major(st.Rdev) == 195 && unix.Minor(st.Rdev) == 0
}
func physical(b []byte, gpu string) {
	values := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, yes := strings.Cut(line, ":")
		if yes && (k == "GPU UUID" || k == "Device Minor") {
			ok(values[k] == "", "duplicate driver GPU field")
			values[k] = strings.TrimSpace(v)
		}
	}
	ok(values["GPU UUID"] == gpu && values["Device Minor"] == "0", "host GPU identity")
}
func leaf(row, uid, cid string) string {
	path := strings.TrimPrefix(row, "0::")
	ok(path != row && filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.Contains(path, "\n"), "cgroup v2 required")
	b := filepath.Base(path)
	parent := filepath.Base(filepath.Dir(path))
	ok((b == cid || b == "cri-containerd-"+cid+".scope") && (parent == "pod"+uid || strings.HasSuffix(parent, "-pod"+strings.ReplaceAll(uid, "-", "_")+".slice")), "UID and container cgroup")
	return path
}
func procData(o *Observation) {
	d := "/proc/" + strconv.Itoa(o.PID)
	read := func(p string) string { return strings.TrimSpace(string(file(p))) }
	start := func() uint64 {
		v := read(d + "/stat")
		i := strings.LastIndex(v, ")")
		ok(i > 0, "PID stat")
		a := strings.Fields(v[i+1:])
		ok(len(a) > 19 && a[0] != "Z" && a[0] != "X", "dead process")
		n, e := strconv.ParseUint(a[19], 10, 64)
		ok(e == nil && n > 0, "PID start")
		return n
	}
	o.StartTicks = start()
	o.Boot = read("/proc/sys/kernel/random/boot_id")
	ok(match(uuid, o.Boot), "boot")
	o.CgroupPath = leaf(read(d+"/cgroup"), o.UID, o.ContainerID)
	path := "/sys/fs/cgroup" + o.CgroupPath
	canon, e := filepath.EvalSymlinks(path)
	ok(e == nil && canon == path, "cgroup symlink")
	ino := stat(path).Ino
	ok(ino > 1 && slices.Contains(strings.Fields(read(path+"/cgroup.procs")), strconv.Itoa(o.PID)), "PID membership")
	o.Cgroup = strconv.FormatUint(ino, 10)
	list, e := filepath.Glob("/proc/driver/nvidia/gpus/*/information")
	ok(e == nil && len(list) == 1, "require one physical GPU")
	physical(file(list[0]), o.GPU)
	o.PCI = filepath.Base(filepath.Dir(list[0]))
	ok(device(stat("/dev/nvidia0")), "host device mismatch")
	if o.Phase == "running" {
		dir := d + "/root/dev"
		ok(stat(dir).Mode&unix.S_IFMT == unix.S_IFDIR && device(stat(dir+"/nvidia0")), "absent or different workload GPU device")
		o.ContainerDeviceObserved = true
	}
	ok(start() == o.StartTicks && leaf(read(d+"/cgroup"), o.UID, o.ContainerID) == o.CgroupPath && stat(path).Ino == ino, "PID or leaf changed")
}
func sample(p Args, h OCI) Observation {
	o := podView(podGET(p), p, h)
	if p.Phase == "creating" {
		cfg := h.Bundle + "/config.json"
		trusted(cfg, false)
		raw := file(cfg)
		ociCheck(raw, p)
		o.OCIConfigSHA256 = digest(raw)
	} else {
		o.PID, o.CRIImage = cri(readRPC("/run/k3s/containerd/containerd.sock", "runtime.v1.RuntimeService/ContainerStatus", request(o.ContainerID)), p, o.ContainerID)
		ok(imageOK(o.Image, o.CRIImage), "CRI image")
	}
	o.GPU = podGPU(readRPC(p.Kubelet+"/pod-resources/kubelet.sock", "v1.PodResourcesLister/List", nil), p)
	cp := p.Kubelet + "/device-plugins/kubelet_internal_checkpoint"
	trusted(cp, false)
	raw := file(cp)
	checkpoint(raw, p, o.GPU)
	o.CheckpointSHA256 = digest(raw)
	procData(&o)
	return o
}
func result(p Args, a, b Observation) map[string]any {
	ok(a == b, "inconsistent observations")
	out := map[string]any{"observation": a, "samples": 2, "release_ready": false, "hardware_verified": false, "may_release": false, "attested_assignment": false}
	if p.VM != "" || p.UEID != "" {
		ok(p.VM != "" && p.UEID != "" && a.Image == image && a.Container == "vllm", "incomplete R5 inputs")
		m := Allocation{p.VM, p.UEID, a.GPU, a.Node, a.UID, a.Boot, a.ContainerID, a.Cgroup, a.Container, a.PodSpecHash, a.Image, model, a.RuntimeClass, int64(a.PID)}
		out["R5Candidate"] = m
		out["candidate_sha256"] = digest(encode(m))
		out["platform_pins_verified"] = false
	}
	return out
}
func main() {
	defer func() {
		if e := recover(); e != nil {
			msg := "collection error"
			if v, b := e.(string); b {
				msg = v
			}
			json.NewEncoder(os.Stdout).Encode(map[string]any{"error": msg, "release_ready": false, "may_release": false})
			os.Exit(1)
		}
	}()
	var p Args
	for k, v := range map[string]*string{"phase": &p.Phase, "namespace": &p.Namespace, "pod": &p.Pod, "container": &p.Container, "node": &p.Node, "uid": &p.UID, "client-cert": &p.Cert, "client-key": &p.Key, "ca": &p.CA, "vm": &p.VM, "ueid": &p.UEID} {
		flag.StringVar(v, k, "", k)
	}
	flag.StringVar(&p.Kubelet, "kubelet-root", "/var/lib/kubelet", "protected kubelet root")
	flag.Parse()
	ok(flag.NArg() == 0 && (p.Phase == "running" || p.Phase == "creating") && match(uuid, p.UID), "phase and pinned UID")
	for _, v := range []string{p.Namespace, p.Pod, p.Node, p.Container} {
		ok(match("[a-z0-9][a-z0-9.-]{0,252}", v) && !strings.Contains(v, ".."), "resource name")
	}
	time.AfterFunc(12*time.Second, func() { os.Exit(124) })
	started := time.Now()
	var h OCI
	if p.Phase == "creating" {
		decode(limited(os.Stdin), &h)
	}
	a := sample(p, h)
	b := sample(p, h)
	out := result(p, a, b)
	out["started_utc"] = started.UTC()
	out["ended_utc"] = time.Now().UTC()
	out["elapsed_ns"] = time.Since(started).Nanoseconds()
	ok(json.NewEncoder(os.Stdout).Encode(out) == nil, "output")
}
