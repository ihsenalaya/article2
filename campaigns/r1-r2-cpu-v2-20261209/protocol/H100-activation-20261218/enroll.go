// Linux H0 provisioning. Reads the Azure guest report, binds a new local
// evidence key only to a separately supplied PCR policy and certifies its name.
// No replace, clear, undefine, PCR extend, software signing fallback or key release.
package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	t "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	platform "runtimeguard.local/hcpu-platform"
)

const akHandle = 0x81000003
const keyHandle = 0x81015701
const index = 0x01400001

type anchor struct {
	VM, Product, Composite, Measurement, AKHash, Challenge, Name string
	Expires                                                      int64
}
type record struct {
	NV, VCEK, AK       []byte
	Composite, KeyName string
	Handle             uint32
	Proof              tr.Proof
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func need(b bool, reason string) {
	if !b {
		panic(reason)
	}
}
func hash(b []byte) string { x := sha256.Sum256(b); return hex.EncodeToString(x[:]) }
func raw(s string, n int) []byte {
	b, e := hex.DecodeString(s)
	must(e)
	need(len(b) == n && hex.EncodeToString(b) == s, "encoding")
	return b
}
func emit(v any) { must(json.NewEncoder(os.Stdout).Encode(v)) }
func read(p string, v any) {
	f, e := os.Open(p)
	must(e)
	defer f.Close()
	info, e := f.Stat()
	must(e)
	need(info.Mode().IsRegular() && info.Size() < 1024*1024, "oversized")
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	must(d.Decode(v))
	need(d.Decode(new(any)) == io.EOF, "trailing input")
}
func nv(dev transport.TPM) []byte {
	r, e := (t.NVReadPublic{NVIndex: t.TPMHandle(index)}).Execute(dev)
	must(e)
	v, e := r.NVPublic.Contents()
	must(e)
	need(v.NVIndex == index && v.DataSize >= 1236 && v.DataSize <= 8192, "unexpected NV")
	var data []byte
	for len(data) < int(v.DataSize) {
		size := min(256, int(v.DataSize)-len(data))
		block, e := (t.NVRead{AuthHandle: t.TPMRHOwner, NVIndex: t.NamedHandle{Handle: index, Name: r.NVName}, Size: uint16(size), Offset: uint16(len(data))}).Execute(dev)
		must(e)
		need(len(block.Data.Buffer) == size, "truncated NV")
		data = append(data, block.Data.Buffer...)
	}
	return data
}
func report(b []byte) []byte {
	need(len(b) >= 1236, "HCL size")
	n := int(binary.LittleEndian.Uint32(b[8:12]))
	need(n >= 1236 && n <= len(b) && bytes.Equal(b[n:], make([]byte, len(b)-n)), "HCL padding")
	return b[:n]
}
func cert() []byte {
	h := &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequest("GET", "http://169.254.169.254/metadata/THIM/amd/certification", nil)
	must(e)
	req.Header.Set("Metadata", "true")
	resp, e := h.Do(req)
	must(e)
	defer resp.Body.Close()
	need(resp.StatusCode == 200, "THIM status")
	var data struct {
		VCEK string `json:"vcekCert"`
	}
	must(json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&data))
	b, rest := pem.Decode([]byte(data.VCEK))
	need(b != nil && b.Type == "CERTIFICATE" && len(bytes.TrimSpace(rest)) == 0, "THIM VCEK")
	return b.Bytes
}
func pcr(dev transport.TPM) string {
	resp, e := (t.PCRRead{PCRSelectionIn: tr.Selection()}).Execute(dev)
	must(e)
	need(bytes.Equal(t.Marshal(resp.PCRSelectionOut), t.Marshal(tr.Selection())) && len(resp.PCRValues.Digests) == 4, "PCR selection")
	var data []byte
	for _, v := range resp.PCRValues.Digests {
		need(len(v.Buffer) == 32, "PCR digest")
		data = append(data, v.Buffer...)
	}
	return hash(data)
}
func auth(h t.TPMHandle, n t.TPM2BName) t.AuthHandle {
	return t.AuthHandle{Handle: h, Name: n, Auth: t.PasswordAuth(nil)}
}
func readAK(dev transport.TPM) (t.AuthHandle, []byte) {
	r, e := (t.ReadPublic{ObjectHandle: t.TPMHandle(akHandle)}).Execute(dev)
	must(e)
	a, e := r.OutPublic.Contents()
	must(e)
	k, e := t.Pub(*a)
	must(e)
	pub, ok := k.(*rsa.PublicKey)
	need(ok, "AK type")
	return auth(akHandle, r.Name), x509.MarshalPKCS1PublicKey(pub)
}
func provision(dev transport.TPM, p anchor) string {
	need(time.Now().Unix() < p.Expires && pcr(dev) == p.Composite, "PCR policy or deadline")
	_, der := readAK(dev)
	need(hash(der) == p.AKHash, "AK history mismatch")
	space, e := (t.GetCapability{Capability: t.TPMCapHandles, Property: keyHandle, PropertyCount: 1}).Execute(dev)
	must(e)
	handles, e := space.CapabilityData.Data.Handles()
	must(e)
	need(len(handles.Handle) == 0 || handles.Handle[0] != keyHandle, "occupied handle: no replacement")
	area, e := tr.KeyTemplate(raw(p.Composite, 32))
	must(e)
	key, e := (t.CreatePrimary{PrimaryHandle: t.TPMRHOwner, InPublic: t.New2B(area)}).Execute(dev)
	must(e)
	defer (t.FlushContext{FlushHandle: key.ObjectHandle}).Execute(dev)
	a, e := key.OutPublic.Contents()
	must(e)
	_, e = tr.CheckKey(a, raw(p.Composite, 32))
	must(e)
	need(time.Now().Unix() < p.Expires, "provisioning expired")
	// The source is always the fresh transient handle. Never pass an existing persistent object for eviction.
	need(uint32(key.ObjectHandle)>>24 == 0x80, "transient handle")
	_, e = (t.EvictControl{Auth: t.TPMRHOwner, ObjectHandle: t.NamedHandle{Handle: key.ObjectHandle, Name: key.Name}, PersistentHandle: keyHandle}).Execute(dev)
	must(e)
	return hex.EncodeToString(key.Name.Buffer)
}

func platformAK(r record, p anchor) *rsa.PublicKey {
	need(r.Composite == p.Composite && hash(r.AK) == p.AKHash, "unapproved PCR or AK")
	ak, e := platform.HCLKey(report(r.NV), r.VCEK, raw(p.Measurement, 48), p.Product, p.VM, time.Now())
	must(e)
	need(bytes.Equal(x509.MarshalPKCS1PublicKey(ak), r.AK), "unbound AK")
	return ak
}
func collect(dev transport.TPM, p anchor, mode string) record {
	ak, der := readAK(dev)
	r := record{Composite: pcr(dev), AK: der, NV: nv(dev), VCEK: cert()}
	if mode == "inventory" {
		return r
	}
	if mode == "provision" {
		platformAK(r, p)
		need(p.Name == "", "unexpected existing key")
		p.Name = provision(dev, p)
	}
	pub, e := (t.ReadPublic{ObjectHandle: t.TPMHandle(keyHandle)}).Execute(dev)
	must(e)
	r.Handle = keyHandle
	r.KeyName = hex.EncodeToString(pub.Name.Buffer)
	need(r.KeyName == p.Name && hash(der) == p.AKHash && r.Composite == p.Composite, "key identity or PCR")
	area, e := pub.OutPublic.Contents()
	must(e)
	_, e = tr.CheckKey(area, raw(p.Composite, 32))
	must(e)
	challenge := t.TPM2BData{Buffer: raw(p.Challenge, 32)}
	scheme := t.TPMTSigScheme{Scheme: t.TPMAlgNull}
	c, e := (t.Certify{ObjectHandle: auth(keyHandle, pub.Name), SignHandle: ak, QualifyingData: challenge, InScheme: scheme}).Execute(dev)
	must(e)
	q, e := (t.Quote{SignHandle: ak, QualifyingData: challenge, InScheme: scheme, PCRSelect: tr.Selection()}).Execute(dev)
	must(e)
	sig := func(s t.TPMTSignature) []byte {
		a, e := s.Signature.RSASSA()
		must(e)
		need(a.Hash == t.TPMAlgSHA256, "wrong AK hash")
		return a.Sig.Buffer
	}
	r.Proof = tr.Proof{Public: pub.OutPublic.Bytes(), Certify: c.CertifyInfo.Bytes(), CertSignature: sig(c.Signature), Quote: q.Quoted.Bytes(), QuoteSignature: sig(q.Signature)}
	need(pcr(dev) == p.Composite && time.Now().Unix() < p.Expires, "expired or PCR drift")
	return r
}
func main() {
	defer func() {
		if e := recover(); e != nil {
			fmt.Fprintln(os.Stderr, "H0 enrollment stopped", e)
			os.Exit(75)
		}
	}()
	need(len(os.Args) >= 3, "mode and independent pin required")
	var p anchor
	mode := os.Args[1]
	read(os.Args[2], &p)
	now := time.Now().Unix()
	need(p.Expires > now && p.Expires <= now+300 && tr.HashString(p.Challenge) && tr.HashString(p.Composite) && tr.HashString(p.AKHash), "expired or unpinned")
	switch mode {
	case "inventory", "provision", "quote":
		need(len(os.Args) == 3, "unexpected input")
		dev, e := linuxtpm.Open("/dev/tpmrm0")
		must(e)
		defer dev.Close()
		emit(collect(dev, p, mode))
	case "identify", "verify":
		need(len(os.Args) == 4, "evidence path")
		var r record
		read(os.Args[3], &r)
		ak := platformAK(r, p)
		if mode == "identify" {
			emit(map[string]any{"signed_hcl": true, "pcr_matches_prior": true, "may_release": false})
			return
		}
		need(r.Handle == keyHandle && (p.Name == "" || p.Name == r.KeyName), "handle or enrollment drift")
		verifyEnrollment(ak, raw(p.Composite, 32), raw(p.Challenge, 32), r.KeyName, r.Proof)
		need(time.Now().Unix() < p.Expires, "expired")
		emit(map[string]any{"certified": true, "quote": true, "handle": r.Handle, "key_name": r.KeyName, "may_release": false, "live_workload": false})
	default:
		panic("unsupported operation")
	}
}

// Verify the independent installation challenge, never a fabricated workload Session.
// Fresh Pod measurements must use tpmtrust.VerifyTPM and Session.Challenge instead.
func verifyEnrollment(ak *rsa.PublicKey, composite, nonce []byte, name string, p tr.Proof) {
	need(ak.N.BitLen() >= 2048 && ak.E == 65537 && len(nonce) == 32, "AK or challenge")
	verify := func(data, sig []byte, kind t.TPMST) *t.TPMSAttest {
		need(len(data) > 0 && len(data) <= 4096 && len(sig) == ak.Size(), "signature framing")
		h := sha256.Sum256(data)
		must(rsa.VerifyPKCS1v15(ak, crypto.SHA256, h[:], sig))
		a, e := t.Unmarshal[t.TPMSAttest](data)
		must(e)
		need(bytes.Equal(t.Marshal(*a), data) && a.Type == kind && a.ClockInfo.Safe && len(a.QualifiedSigner.Buffer) > 0 && bytes.Equal(a.ExtraData.Buffer, nonce), "TPM record")
		return a
	}
	c := verify(p.Certify, p.CertSignature, t.TPMSTAttestCertify)
	q := verify(p.Quote, p.QuoteSignature, t.TPMSTAttestQuote)
	need(bytes.Equal(c.QualifiedSigner.Buffer, q.QualifiedSigner.Buffer) && c.FirmwareVersion == q.FirmwareVersion && c.ClockInfo.ResetCount == q.ClockInfo.ResetCount && c.ClockInfo.RestartCount == q.ClockInfo.RestartCount && c.ClockInfo.Clock <= q.ClockInfo.Clock, "TPM continuity")
	cert, e := c.Attested.Certify()
	must(e)
	need(name == "000b"+hash(p.Public) && name == hex.EncodeToString(cert.Name.Buffer) && len(p.Public) <= 2048, "key name")
	quote, e := q.Attested.Quote()
	must(e)
	need(bytes.Equal(t.Marshal(quote.PCRSelect), t.Marshal(tr.Selection())) && bytes.Equal(quote.PCRDigest.Buffer, composite), "PCR quote")
	area, e := t.Unmarshal[t.TPMTPublic](p.Public)
	must(e)
	need(bytes.Equal(t.Marshal(*area), p.Public), "key area")
	_, e = tr.CheckKey(area, composite)
	must(e)
}
