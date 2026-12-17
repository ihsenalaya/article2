package main

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	pb "google.golang.org/protobuf/encoding/protowire"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
)

const uid = "aabbccdd-1234-1234-1234-0123456789ab"
const gpu = "GPU-bbbb1234-2222-3333-4444-555555555555"

var cid = strings.Repeat("a", 64)
var args = Args{Phase: "running", Namespace: "lab", Pod: "probe", Container: "vllm", Node: "n1", UID: uid}

type M = map[string]any

func reject(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("unexpected success")
		}
	}()
	f()
}
func msg(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
func data(i pb.Number, b []byte) []byte { return pb.AppendBytes(pb.AppendTag(nil, i, pb.BytesType), b) }
func txt(i pb.Number, s string) []byte  { return data(i, []byte(s)) }
func num(i pb.Number, n uint64) []byte {
	return pb.AppendVarint(pb.AppendTag(nil, i, pb.VarintType), n)
}
func kv(i pb.Number, k, v string) []byte { return data(i, msg(txt(1, k), txt(2, v))) }
func pod(name string, ids ...string) []byte {
	d := txt(1, "nvidia.com/gpu")
	for _, id := range ids {
		d = append(d, txt(2, id)...)
	}
	return data(1, msg(txt(1, name), txt(2, "lab"), data(3, msg(txt(1, "vllm"), data(2, d)))))
}
func base() M {
	return M{"metadata": M{"name": "probe", "uid": uid, "namespace": "lab"}, "spec": M{"runtimeClassName": "nvidia", "nodeName": "n1", "containers": []M{{"name": "vllm", "image": image, "resources": M{"limits": M{"nvidia.com/gpu": "1"}}}}}, "status": M{"phase": "Pending"}}
}
func TestCreating(t *testing.T) {
	p := args
	p.Phase = "creating"
	h := OCI{"creating", cid, "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/" + cid, 45}
	o := podView(encode(base()), p, h)
	if o.PID != 45 || o.ContainerDeviceObserved || o.CRIImage != "" {
		t.Fatal(o)
	}
	p.VM = "test"
	p.UEID = "test"
	out := result(p, o, o)
	if out["release_ready"] != false || out["hardware_verified"] != false || out["may_release"] != false {
		t.Fatal("release")
	}
	reject(t, func() { podView(encode(base()), args, h) })
	h.Status = "running"
	reject(t, func() { podView(encode(base()), p, h) })
	h.Status = "creating"
	h.Bundle = "/tmp/other"
	reject(t, func() { podView(encode(base()), p, h) })
}
func TestOCI(t *testing.T) {
	a := M{"io.kubernetes.cri.sandbox-namespace": "lab", "io.kubernetes.cri.sandbox-name": "probe", "io.kubernetes.cri.container-name": "vllm", "io.kubernetes.cri.container-type": "container"}
	ociCheck(encode(M{"annotations": a}), args)
	a["io.kubernetes.cri.container-type"] = "sandbox"
	reject(t, func() { ociCheck(encode(M{"annotations": a}), args) })
}
func TestRunning(t *testing.T) {
	doc := base()
	c := M{"name": "vllm", "containerID": "containerd://" + cid, "imageID": configRef, "state": M{"running": M{}}}
	doc["status"] = M{"phase": "Running", "containerStatuses": []M{c}}
	o := podView(encode(doc), args, OCI{})
	if o.ContainerID != cid {
		t.Fatal("cid")
	}
	c["imageID"] = "foreign"
	reject(t, func() { podView(encode(doc), args, OCI{}) })
	c["imageID"] = configRef
	doc["metadata"].(M)["uid"] = "other"
	reject(t, func() { podView(encode(doc), args, OCI{}) })
}
func TestContinuity(t *testing.T) {
	a := Observation{UID: uid, PID: 12, StartTicks: 99, GPU: gpu}
	for _, b := range []Observation{{UID: uid, PID: 12, StartTicks: 98, GPU: gpu}, {UID: uid, PID: 12, StartTicks: 99, GPU: "0"}, {UID: uid, PID: 12, StartTicks: 99, GPU: gpu, Cgroup: "999"}} {
		reject(t, func() { result(args, a, b) })
	}
}
func TestAllocation(t *testing.T) {
	if podGPU(pod("probe", gpu), args) != gpu {
		t.Fatal("gpu")
	}
	for _, b := range [][]byte{nil, pod("probe", "0"), pod("probe", "MIG-"+gpu), pod("other", gpu), pod("probe", gpu, gpu), msg(pod("probe", gpu), pod("other", gpu)), msg(pod("probe", gpu), pod("probe", gpu))} {
		reject(t, func() { podGPU(b, args) })
	}
}
func TestCheckpoint(t *testing.T) {
	e := M{"ResourceName": "nvidia.com/gpu", "ContainerName": "vllm", "PodUID": uid, "DeviceIDs": M{"0": []string{gpu}}}
	cp := func() { checkpoint(encode(M{"Data": M{"PodDeviceEntries": []M{e}}}), args, gpu) }
	cp()
	e["PodUID"] = "other"
	reject(t, cp)
	e["PodUID"] = uid
	e["ContainerName"] = "launcher"
	reject(t, cp)
	e["ContainerName"] = "vllm"
	e["DeviceIDs"] = M{"-1": []string{"0"}}
	reject(t, cp)
	reject(t, func() {
		checkpoint(encode(M{"Data": M{"RegisteredDevices": M{"nvidia.com/gpu": []string{gpu}}}}), args, gpu)
	})
}
func TestCRI(t *testing.T) {
	s := msg(txt(1, cid), data(2, txt(1, "vllm")), num(3, 1), num(5, 42), txt(9, image))
	for k, v := range map[string]string{"pod.namespace": "lab", "pod.name": "probe", "pod.uid": uid, "container.name": "vllm"} {
		s = append(s, kv(12, "io.kubernetes."+k, v)...)
	}
	body := msg(data(1, s), kv(2, "info", "{\"pid\":123}"))
	pid, im := cri(body, args, cid)
	if pid != 123 || im != image {
		t.Fatal("identity")
	}
	p := args
	p.UID = "old"
	reject(t, func() { cri(body, p, cid) })
	reject(t, func() { cri(body, args, "other") })
	reject(t, func() { cri(msg(body, data(1, s)), args, cid) })
	reject(t, func() { cri(msg(data(1, s), kv(2, "info", "{\"pid\":123,\"pid\":124}")), args, cid) })
}
func TestHost(t *testing.T) {
	row := "0::/kubepods.slice/kubepods-burstable-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice/cri-containerd-" + cid + ".scope"
	leaf(row, uid, cid)
	reject(t, func() { leaf(row, "other", cid) })
	reject(t, func() { leaf(row, uid, "other") })
	physical([]byte("GPU UUID: "+gpu+"\nDevice Minor: 0\n"), gpu)
	reject(t, func() { physical([]byte("GPU UUID: "+gpu+"\nDevice Minor: 0\n"), "GPU-other") })
	if !device(unix.Stat_t{Rdev: unix.Mkdev(195, 0), Mode: unix.S_IFCHR}) || device(unix.Stat_t{Rdev: unix.Mkdev(195, 1), Mode: unix.S_IFCHR}) {
		t.Fatal("minor")
	}
}
func TestLocalH2(t *testing.T) {
	d, e := os.MkdirTemp("/dev/shm", "r7-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(d)
	sock := d + "/fake"
	listener, e := net.Listen("unix", sock)
	if e != nil {
		t.Fatal(e)
	}
	proto := new(http.Protocols)
	proto.SetUnencryptedHTTP2(true)
	srv := &http.Server{Protocols: proto, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.ProtoMajor != 2 || r.Method != "POST" || len(q) != 5 {
			w.WriteHeader(400)
			return
		}
		v := pod("probe", gpu)
		b := make([]byte, 5)
		binary.BigEndian.PutUint32(b[1:], uint32(len(v)))
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.Write(append(b, v...))
		status := "0"
		if r.URL.Path != "/v1.PodResourcesLister/List" {
			status = "7"
		}
		w.Header().Set("Grpc-Status", status)
	})}
	go srv.Serve(listener)
	defer srv.Close()
	peer := func(c net.Conn) error { return nil }
	if podGPU(rpc(sock, "v1.PodResourcesLister/List", nil, peer), args) != gpu {
		t.Fatal("gRPC")
	}
	reject(t, func() { rpc(sock, "forbidden", nil, peer) })
	reject(t, func() { rpc(sock, "v1.PodResourcesLister/List", nil, func(net.Conn) error { return os.ErrPermission }) })
}
