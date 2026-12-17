package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"golang.org/x/sys/unix"
	pb "google.golang.org/protobuf/encoding/protowire"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const size = 8 << 20

func limited(r io.Reader) []byte {
	v, e := io.ReadAll(io.LimitReader(r, size+1))
	ok(e == nil && len(v) <= size, "read limit")
	return v
}
func file(p string) []byte {
	f, e := os.Open(p)
	ok(e == nil, "read "+filepath.Base(p))
	defer f.Close()
	return limited(f)
}
func trusted(p string, socket bool) {
	ok(filepath.IsAbs(p) && filepath.Clean(p) == p, "host path")
	for q := p; ; q = filepath.Dir(q) {
		var st unix.Stat_t
		ok(unix.Lstat(q, &st) == nil && st.Uid == 0, "untrusted "+filepath.Base(q))
		if q == p && socket {
			ok(st.Mode&unix.S_IFMT == unix.S_IFSOCK, "Unix socket")
		} else {
			typ := uint32(unix.S_IFDIR)
			if q == p {
				typ = unix.S_IFREG
			}
			ok(st.Mode&unix.S_IFMT == typ && st.Mode&0022 == 0, "protected host file "+filepath.Base(q))
		}
		if q == "/" {
			break
		}
	}
}
func rootPeer(c net.Conn) error {
	raw, e := c.(*net.UnixConn).SyscallConn()
	if e != nil {
		return e
	}
	var u *unix.Ucred
	var failure error
	e = raw.Control(func(fd uintptr) { u, failure = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if e != nil || failure != nil || u == nil || u.Uid != 0 || u.Pid <= 0 {
		return os.ErrPermission
	}
	return nil
}
func exchange(c *http.Client, req *http.Request) *http.Response {
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := c.Do(req)
	ok(e == nil && resp.StatusCode == 200, "read-only request failed "+req.URL.Path)
	return resp
}
func podGET(p Args) []byte {
	for _, v := range []string{p.CA, p.Cert, p.Key} {
		trusted(v, false)
	}
	private, e := os.Stat(p.Key)
	ok(e == nil && private.Mode().Perm()&0077 == 0, "client key permissions")
	pool := x509.NewCertPool()
	ok(pool.AppendCertsFromPEM(file(p.CA)), "CA")
	pair, e := tls.X509KeyPair(file(p.Cert), file(p.Key))
	ok(e == nil, "client identity")
	t := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}}
	defer t.CloseIdleConnections()
	req, e := http.NewRequest("GET", "https://127.0.0.1:6443/api/v1/namespaces/"+p.Namespace+"/pods/"+p.Pod, nil)
	ok(e == nil, "pod path")
	r := exchange(&http.Client{Transport: t, Timeout: 2 * time.Second}, req)
	defer r.Body.Close()
	return limited(r.Body)
}
func rpc(sock, method string, body []byte, peer func(net.Conn) error) []byte {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	t := &http.Transport{Protocols: protocols, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, e := (&net.Dialer{}).DialContext(ctx, "unix", sock)
		if e != nil {
			return nil, e
		}
		if e = peer(c); e != nil {
			c.Close()
			return nil, e
		}
		return c, nil
	}}
	defer t.CloseIdleConnections()
	frame := make([]byte, 5)
	binary.BigEndian.PutUint32(frame[1:], uint32(len(body)))
	req, e := http.NewRequest("POST", "http://localhost/"+method, bytes.NewReader(append(frame, body...)))
	ok(e == nil, "RPC")
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	r := exchange(&http.Client{Transport: t, Timeout: 2 * time.Second}, req)
	defer r.Body.Close()
	raw := limited(r.Body)
	ok(r.ProtoMajor == 2 && strings.Split(r.Header.Get("Content-Type"), ";")[0] == "application/grpc" && len(r.Trailer.Values("Grpc-Status")) == 1 && r.Trailer.Get("Grpc-Status") == "0" && r.Header.Get("Grpc-Status") == "" && len(raw) >= 5 && raw[0] == 0 && int(binary.BigEndian.Uint32(raw[1:])) == len(raw)-5, "invalid gRPC response")
	return raw[5:]
}
func readRPC(sock, method string, msg []byte) []byte {
	trusted(sock, true)
	return rpc(sock, method, msg, rootPeer)
}
func parts(b []byte, f pb.Number, kind pb.Type) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		i, t, n := pb.ConsumeTag(b)
		ok(n > 0 && i > 0 && t != pb.StartGroupType && t != pb.EndGroupType, "protobuf tag")
		b = b[n:]
		l := pb.ConsumeFieldValue(i, t, b)
		ok(l > 0, "protobuf value")
		if i == f {
			ok(t == kind, "protobuf type")
			v := b[:l]
			if t == pb.BytesType {
				v, n = pb.ConsumeBytes(v)
				ok(n == l, "protobuf bytes")
			}
			out = append(out, v)
		}
		b = b[l:]
	}
	return out
}
func many(b []byte, i pb.Number) [][]byte { return parts(b, i, pb.BytesType) }
func one(b []byte, i pb.Number) []byte {
	v := many(b, i)
	ok(len(v) == 1 && len(v[0]) > 0, "missing or duplicate field")
	return v[0]
}
func str(b []byte, i pb.Number) string { return string(one(b, i)) }
func number(b []byte, i pb.Number) uint64 {
	v := parts(b, i, pb.VarintType)
	ok(len(v) == 1, "missing number")
	u, n := pb.ConsumeVarint(v[0])
	ok(n > 0, "integer")
	return u
}
func pairs(b []byte, i pb.Number) map[string]string {
	m := map[string]string{}
	for _, p := range many(b, i) {
		k := str(p, 1)
		_, exists := m[k]
		ok(!exists, "duplicate label")
		v := many(p, 2)
		ok(len(v) <= 1, "label")
		m[k] = ""
		if len(v) > 0 {
			m[k] = string(v[0])
		}
	}
	return m
}
func request(cid string) []byte {
	return pb.AppendVarint(pb.AppendTag(pb.AppendString(pb.AppendTag(nil, 1, pb.BytesType), cid), 2, pb.VarintType), 1)
}
func podGPU(raw []byte, p Args) string {
	var gpu string
	found, containers := 0, 0
	for _, pod := range many(raw, 1) {
		target := str(pod, 1) == p.Pod && str(pod, 2) == p.Namespace
		if target {
			found++
		}
		for _, c := range many(pod, 3) {
			tracked := target && str(c, 1) == p.Container
			if tracked {
				containers++
				ok(len(many(c, 5)) == 0, "DRA unsupported")
			}
			for _, d := range many(c, 2) {
				if str(d, 1) == "nvidia.com/gpu" {
					ok(tracked && gpu == "", "shared or ambiguous GPU")
					gpu = str(d, 2)
					ok(validGPU(gpu), "GPU UUID required")
				}
			}
		}
	}
	ok(found == 1 && containers == 1 && gpu != "", "missing or duplicate PodResources allocation")
	return gpu
}
func cri(raw []byte, p Args, cid string) (int, string) {
	s := one(raw, 1)
	ok(str(s, 1) == cid && str(one(s, 2), 1) == p.Container && number(s, 3) == 1 && number(s, 5) > 0, "CRI identity or state")
	labels := pairs(s, 12)
	for k, v := range map[string]string{"pod.name": p.Pod, "pod.namespace": p.Namespace, "pod.uid": p.UID, "container.name": p.Container} {
		ok(labels["io.kubernetes."+k] == v, "CRI "+k)
	}
	var info struct {
		PID      int
		Removing bool
	}
	decode([]byte(pairs(raw, 2)["info"]), &info)
	ok(info.PID > 1 && !info.Removing, "no live PID")
	return info.PID, str(s, 9)
}
