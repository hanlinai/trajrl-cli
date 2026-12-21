package gpuattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/hanlinai/trajrl-cli/internal/proto"
)

type pbtNRAS struct {
	key, otherKey *ecdsa.PrivateKey
	kid           string
	x5c           map[string]string
	srv           *httptest.Server
	nras          *NRAS

	mu       sync.Mutex
	answers  map[string]pbtAnswer
	requests map[string][][]byte
}

type pbtAnswer struct {
	code int
	body []byte
}

func pbtCert(t *testing.T, cn string, pub any, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, ca bool, notAfter time.Time) (*x509.Certificate, string) {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial.Add(serial, big.NewInt(1)), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: ca}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, base64.StdEncoding.EncodeToString(der)
}

func pbtNewNRAS(t *testing.T) *pbtNRAS {
	t.Helper()
	gen := func(c elliptic.Curve) *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey, foreignRootKey := gen(elliptic.P384()), gen(elliptic.P384())
	f := &pbtNRAS{key: gen(elliptic.P384()), otherKey: gen(elliptic.P384()), kid: "nv-eat-kid-pbt", x5c: map[string]string{},
		answers: map[string]pbtAnswer{}, requests: map[string][][]byte{}}
	p256 := gen(elliptic.P256())
	later := time.Now().Add(time.Hour)
	root, _ := pbtCert(t, "pbt intermediate", &rootKey.PublicKey, nil, rootKey, true, later)
	foreign, _ := pbtCert(t, "pbt foreign", &foreignRootKey.PublicKey, nil, foreignRootKey, true, later)
	_, f.x5c["good"] = pbtCert(t, "pbt signer", &f.key.PublicKey, root, rootKey, false, later)
	_, f.x5c["foreign"] = pbtCert(t, "pbt signer", &f.key.PublicKey, foreign, foreignRootKey, false, later)
	_, f.x5c["selfsigned"] = pbtCert(t, "pbt signer", &f.key.PublicKey, nil, f.key, false, later)
	_, f.x5c["expired"] = pbtCert(t, "pbt signer", &f.key.PublicKey, root, rootKey, false, time.Now().Add(-time.Minute))
	_, f.x5c["p256"] = pbtCert(t, "pbt signer", &p256.PublicKey, root, rootKey, false, later)
	_, f.x5c["otherkey"] = pbtCert(t, "pbt other signer", &f.otherKey.PublicKey, root, rootKey, false, later)
	f.x5c["garbage"] = "AAAA"
	f.x5c["notbase64"] = "!!!"
	old := nrasRoots
	pool := x509.NewCertPool()
	pool.AddCert(root)
	nrasRoots = pool
	t.Cleanup(func() { nrasRoots = old })
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests[r.URL.Path] = append(f.requests[r.URL.Path], body)
		a, ok := f.answers[r.URL.Path]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(a.code)
		w.Write(a.body)
	}))
	t.Cleanup(f.srv.Close)
	f.nras = &NRAS{URL: f.srv.URL + "/", Client: f.srv.Client()}
	return f
}

func (f *pbtNRAS) reset() {
	f.mu.Lock()
	f.answers, f.requests = map[string]pbtAnswer{}, map[string][][]byte{}
	f.mu.Unlock()
}

func (f *pbtNRAS) answer(path string, code int, body []byte) {
	f.mu.Lock()
	f.answers[path] = pbtAnswer{code, body}
	f.mu.Unlock()
}

func (f *pbtNRAS) asked(path string) [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests[path])
}

func (f *pbtNRAS) jwks(certs ...string) []byte {
	type key struct {
		Kid string   `json:"kid"`
		Kty string   `json:"kty"`
		X5c []string `json:"x5c"`
	}
	var keys []key
	for _, c := range certs {
		keys = append(keys, key{Kid: f.kid, Kty: "EC", X5c: []string{f.x5c[c]}})
	}
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

func pbtB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pbtJWT(key *ecdsa.PrivateKey, header map[string]any, claims any) string {
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(claims)
	in := pbtB64(hb) + "." + pbtB64(pb)
	d := sha512.Sum384([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	return in + "." + pbtB64(sig)
}

type pbtToken struct {
	key    *ecdsa.PrivateKey
	header map[string]any
	claims map[string]any
	raw    string
}

func (t *pbtToken) String() string {
	if t.raw != "" {
		return t.raw
	}
	return pbtJWT(t.key, t.header, t.claims)
}

type pbtBundle struct {
	prefix  string
	overall *pbtToken
	devices []*pbtToken
	names   []string
	submods map[string]any
	raw     []byte
}

func pbtChainOK() map[string]any {
	return map[string]any{"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good", "x-nvidia-cert-expiration-date": "2030-01-01T00:00:00Z"}
}

func (f *pbtNRAS) std(nonce []byte) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": nrasIssuer, "exp": now + 300, "nbf": now - 5, "iat": now - 5, "jti": "pbt", "eat_nonce": hex.EncodeToString(nonce)}
}

func (f *pbtNRAS) gpuToken(nonce []byte, i int, hwmodel string, pdis []string) *pbtToken {
	c := f.std(nonce)
	maps.Copy(c, map[string]any{
		"measres": "success", "dbgstat": "disabled", "secboot": true,
		"x-nvidia-gpu-attestation-report-nonce-match": true, "x-nvidia-gpu-arch-check": true,
		"hwmodel": hwmodel, "ueid": strconv.Itoa(478176379286082186 + i), "oemid": "5703",
		"x-nvidia-gpu-driver-version": "595.91.07", "x-nvidia-gpu-vbios-version": "96.00.CF.00.02",
		"x-nvidia-gpu-attestation-report-cert-chain": pbtChainOK(), "x-nvidia-gpu-driver-rim-cert-chain": pbtChainOK(), "x-nvidia-gpu-vbios-rim-cert-chain": pbtChainOK(),
		"x-nvidia-gpu-attestation-report-signature-verified": true,
	})
	if pdis != nil {
		c["x-nvidia-gpu-switch-pdis"] = pdis
	}
	return &pbtToken{key: f.key, header: map[string]any{"alg": "ES384", "kid": f.kid, "typ": "JWT"}, claims: c}
}

func (f *pbtNRAS) switchToken(nonce []byte, i int, pdi string, gpuPDIs []string) *pbtToken {
	c := f.std(nonce)
	maps.Copy(c, map[string]any{
		"measres": "success", "dbgstat": "disabled", "secboot": true,
		"x-nvidia-switch-attestation-report-nonce-match": true, "x-nvidia-switch-arch-check": true,
		"hwmodel": "LS10", "ueid": strconv.Itoa(900 + i), "x-nvidia-switch-bios-version": "96.10.55.00.01",
		"x-nvidia-switch-attestation-report-cert-chain": pbtChainOK(), "x-nvidia-switch-bios-rim-cert-chain": pbtChainOK(),
		"x-nvidia-switch-pdi": pdi, "x-nvidia-switch-gpu-pdis": gpuPDIs,
	})
	return &pbtToken{key: f.key, header: map[string]any{"alg": "ES384", "kid": f.kid, "typ": "JWT"}, claims: c}
}

func pbtDigest(tok string) []any {
	sum := sha256.Sum256([]byte(tok))
	return []any{"DIGEST", []any{"SHA-256", hex.EncodeToString(sum[:])}}
}

func (f *pbtNRAS) bundle(prefix string, nonce []byte, devices []*pbtToken) *pbtBundle {
	b := &pbtBundle{prefix: prefix, devices: devices, submods: map[string]any{}}
	c := f.std(nonce)
	c["x-nvidia-overall-att-result"] = true
	c["x-nvidia-ver"] = "3.0"
	c["submods"] = b.submods
	b.overall = &pbtToken{key: f.key, header: map[string]any{"alg": "ES384", "kid": f.kid, "typ": "JWT"}, claims: c}
	for i := range devices {
		b.names = append(b.names, fmt.Sprintf("%s-%d", prefix, i))
	}
	return b
}

func (b *pbtBundle) render(skip int) []byte {
	devs := map[string]string{}
	for j, d := range b.devices {
		if j != skip {
			devs[b.names[j]] = d.String()
		}
	}
	out, _ := json.Marshal([]any{[]any{"JWT", b.overall.String()}, devs})
	return out
}

func (b *pbtBundle) body() []byte {
	if b.raw != nil {
		return b.raw
	}
	devs := map[string]string{}
	for i, d := range b.devices {
		if d == nil {
			continue
		}
		tok := d.String()
		d.raw = tok
		devs[b.names[i]] = tok
		if _, set := b.submods[b.names[i]]; !set {
			b.submods[b.names[i]] = pbtDigest(tok)
		}
	}
	for k, v := range b.submods {
		if v == nil {
			delete(b.submods, k)
		}
	}
	out, _ := json.Marshal([]any{[]any{"JWT", b.overall.String()}, devs})
	return out
}

type pbtNRASWorld struct {
	f      *pbtNRAS
	nonce  []byte
	col    *Collected
	gpu    *pbtBundle
	sw     *pbtBundle
	jwks   []byte
	jwksAt int
	models []string
}

func pbtNRASBase(rt *rapid.T, f *pbtNRAS) *pbtNRASWorld {
	f.reset()
	w := &pbtNRASWorld{f: f, nonce: pbtNonceGen().Draw(rt, "nonce"), jwksAt: 200}
	n := rapid.IntRange(1, 3).Draw(rt, "cards")
	k := rapid.IntRange(0, 2).Draw(rt, "switches")
	hexNonce := hex.EncodeToString(w.nonce)
	w.col = &Collected{ResultMessage: "Ok"}
	var gpuPDIs, swPDIs []string
	for i := range n {
		gpuPDIs = append(gpuPDIs, fmt.Sprintf("%016x", 0x5a00+i))
	}
	for i := range k {
		swPDIs = append(swPDIs, fmt.Sprintf("%016x", 0x5b00+i))
	}
	var gt, st []*pbtToken
	for i := range n {
		w.col.Evidences = append(w.col.Evidences, Device{Arch: "HOPPER", Nonce: hexNonce, Evidence: fmt.Sprintf("ZXZpZGVuY2U%d", i), Certificate: fmt.Sprintf("Y2VydA%d", i)})
		w.col.Products = append(w.col.Products, Product{Name: "NVIDIA H100 80GB HBM3", MemoryMiB: 81559})
		var links []string
		if k > 0 {
			links = swPDIs
		}
		gt = append(gt, f.gpuToken(w.nonce, i, "GH100 A01 GSP BROM", links))
	}
	for i := range k {
		w.col.Switches = append(w.col.Switches, Device{Arch: "LS10", Nonce: hexNonce, Evidence: fmt.Sprintf("c3dpdGNo%d", i), Certificate: "Y2VydA"})
		st = append(st, f.switchToken(w.nonce, i, swPDIs[i], gpuPDIs))
	}
	w.gpu = f.bundle("GPU", w.nonce, gt)
	if k > 0 {
		w.sw = f.bundle("SWITCH", w.nonce, st)
	}
	w.jwks = f.jwks("good")
	return w
}

func (w *pbtNRASWorld) serve() {
	w.f.answer(nrasKeys, w.jwksAt, w.jwks)
	w.f.answer(nrasAttest, 200, w.gpu.body())
	if w.sw != nil {
		w.f.answer(nrasSwitch, 200, w.sw.body())
	}
}

func pbtOtherNonce(nonce []byte) string {
	o := slices.Clone(nonce)
	o[len(o)-1] ^= 1
	return hex.EncodeToString(o)
}

func pbtBreakClaims(rt *rapid.T, t *pbtToken, kind string, nonce []byte, f *pbtNRAS) string {
	common := []string{"measres", "dbgstat", "secboot", "nonceMatch", "eatNonce", "arch", "chain", "sig", "kid", "alg", "iss", "exp", "nbf", "iat", "payloadFlip", "typeOfClaim"}
	fault := rapid.SampledFrom(common).Draw(rt, "claimFault")
	p := "x-nvidia-" + kind + "-"
	del := rapid.IntRange(0, 3).Draw(rt, "absent") == 0
	set := func(k string, v any) {
		if del {
			delete(t.claims, k)
		} else {
			t.claims[k] = v
		}
	}
	now := time.Now().Unix()
	switch fault {
	case "measres":
		set("measres", rapid.SampledFrom([]any{"fail", "", "SUCCESS", "success ", nil, true}).Draw(rt, "value"))
	case "dbgstat":
		set("dbgstat", rapid.SampledFrom([]any{"enabled", "", "Disabled", "disabled-since-boot", nil, false}).Draw(rt, "value"))
	case "secboot":
		set("secboot", rapid.SampledFrom([]any{false, nil}).Draw(rt, "value"))
	case "nonceMatch":
		set(p+"attestation-report-nonce-match", rapid.SampledFrom([]any{false, nil}).Draw(rt, "value"))
	case "eatNonce":
		set("eat_nonce", rapid.SampledFrom([]any{pbtOtherNonce(nonce), "", hex.EncodeToString(nonce[:31]), hex.EncodeToString(nonce) + "00", "zz", nil}).Draw(rt, "value"))
	case "arch":
		if kind == "switch" {
			set(p+"arch-check", rapid.SampledFrom([]any{false, nil, "false", "True", 1, "yes"}).Draw(rt, "value"))
		} else {
			set(p+"arch-check", rapid.SampledFrom([]any{false, nil}).Draw(rt, "value"))
		}
	case "chain":
		names := []string{"attestation-report-cert-chain", "driver-rim-cert-chain", "vbios-rim-cert-chain"}
		if kind == "switch" {
			names = []string{"attestation-report-cert-chain", "bios-rim-cert-chain"}
		}
		name := p + rapid.SampledFrom(names).Draw(rt, "chain")
		set(name, rapid.SampledFrom([]any{
			nil, map[string]any{},
			map[string]any{"x-nvidia-cert-status": "invalid", "x-nvidia-cert-ocsp-status": "good"},
			map[string]any{"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "revoked"},
			map[string]any{"x-nvidia-cert-status": "valid"},
			map[string]any{"x-nvidia-cert-ocsp-status": "good"},
			map[string]any{"x-nvidia-cert-status": "expired", "x-nvidia-cert-ocsp-status": "good"},
			map[string]any{"x-nvidia-cert-status": "VALID", "x-nvidia-cert-ocsp-status": "Good"},
			map[string]any{"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "unknown"},
		}).Draw(rt, "value"))
	case "sig":
		t.key = f.otherKey
	case "kid":
		t.header["kid"] = rapid.SampledFrom([]any{"other", "", nil}).Draw(rt, "value")
	case "alg":
		t.header["alg"] = rapid.SampledFrom([]any{"none", "ES256", "HS384", "es384", "", nil, "RS384"}).Draw(rt, "value")
	case "iss":
		set("iss", rapid.SampledFrom([]any{"https://nras.attestation.nvidia.com/", "http://nras.attestation.nvidia.com", f.srv.URL, "", nil}).Draw(rt, "value"))
	case "exp":
		set("exp", rapid.SampledFrom([]any{now - 3600, now - 61 - 5, 0, -1, nil}).Draw(rt, "value"))
	case "nbf":
		del = false
		set("nbf", rapid.SampledFrom([]any{now + 3600, now + 120}).Draw(rt, "value"))
	case "iat":
		del = false
		set("iat", rapid.SampledFrom([]any{now + 3600, now + 120}).Draw(rt, "value"))
	case "payloadFlip":
		tok := t.String()
		parts := strings.Split(tok, ".")
		part := rapid.IntRange(0, 2).Draw(rt, "part")
		b := []byte(parts[part])
		i := rapid.IntRange(0, len(b)-1).Draw(rt, "at")
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		for {
			c := alphabet[rapid.IntRange(0, len(alphabet)-1).Draw(rt, "char")]
			if c != b[i] {
				b[i] = c
				break
			}
		}
		parts[part] = string(b)
		t.raw = strings.Join(parts, ".")
	case "typeOfClaim":
		del = false
		k := rapid.SampledFrom([]string{"secboot", "measres", "dbgstat", "eat_nonce", "hwmodel", "ueid", p + "attestation-report-nonce-match", p + "attestation-report-cert-chain"}).Draw(rt, "claim")
		t.claims[k] = rapid.SampledFrom([]any{"true", 1, []any{}, map[string]any{"a": 1}, 1.5}).Draw(rt, "value")
		if _, isMap := t.claims[k].(map[string]any); isMap && strings.HasSuffix(k, "cert-chain") {
			t.claims[k] = []any{}
		}
		if s, isStr := t.claims[k].(string); isStr && (k == "hwmodel" || k == "ueid") {
			t.claims[k] = []any{s}
		}
	}
	return fault
}

func pbtBreakBundle(rt *rapid.T, b *pbtBundle, nonce []byte, f *pbtNRAS) string {
	faults := []string{"result", "nonce", "sig", "iss", "exp", "alg", "submodMissing", "submodExtra", "deviceMissing", "deviceExtra", "deviceRenamed", "digestWrong", "digestShape", "shape", "status"}
	if len(b.devices) > 1 {
		faults = append(faults, "devicesSwapped")
	}
	fault := rapid.SampledFrom(faults).Draw(rt, "bundleFault")
	now := time.Now().Unix()
	i := rapid.IntRange(0, len(b.devices)-1).Draw(rt, "device")
	switch fault {
	case "result":
		v := rapid.SampledFrom([]any{false, nil, "absent"}).Draw(rt, "value")
		if v == "absent" {
			delete(b.overall.claims, "x-nvidia-overall-att-result")
		} else {
			b.overall.claims["x-nvidia-overall-att-result"] = v
		}
	case "nonce":
		b.overall.claims["eat_nonce"] = rapid.SampledFrom([]any{pbtOtherNonce(nonce), "", nil}).Draw(rt, "value")
	case "sig":
		b.overall.key = f.otherKey
	case "iss":
		b.overall.claims["iss"] = rapid.SampledFrom([]any{"https://evil.example", "", nil}).Draw(rt, "value")
	case "exp":
		v := rapid.SampledFrom([]any{now - 3600, nil, "absent"}).Draw(rt, "value")
		if v == "absent" {
			delete(b.overall.claims, "exp")
		} else {
			b.overall.claims["exp"] = v
		}
	case "alg":
		b.overall.header["alg"] = rapid.SampledFrom([]any{"none", "ES256", "HS384"}).Draw(rt, "value")
	case "submodMissing":
		b.body()
		delete(b.submods, b.names[i])
		b.raw = b.render(-1)
	case "submodExtra":
		b.submods[b.prefix+"-9"] = pbtDigest("x")
	case "deviceMissing":
		b.body()
		b.raw = b.render(i)
	case "deviceExtra":
		b.body()
		b.names, b.devices = append(b.names, b.prefix+"-9"), append(b.devices, b.devices[0])
		b.raw = b.render(-1)
	case "deviceRenamed":
		b.names[i] = rapid.SampledFrom([]string{b.prefix + "-9", strings.ToLower(b.prefix) + "-" + strconv.Itoa(i), b.prefix + strconv.Itoa(i), "DEV-" + strconv.Itoa(i), b.prefix + "-0" + strconv.Itoa(i)}).Draw(rt, "name")
	case "digestWrong":
		b.submods[b.names[i]] = pbtDigest(b.devices[i].String() + "x")
	case "digestShape":
		tok := b.devices[i].String()
		b.devices[i].raw = tok
		sum := sha256.Sum256([]byte(tok))
		h := hex.EncodeToString(sum[:])
		b.submods[b.names[i]] = rapid.SampledFrom([]any{
			[]any{"DIGEST", []any{"SHA-512", h}}, []any{"digest", []any{"SHA-256", h}}, []any{"DIGEST", []any{"SHA-256"}}, []any{"DIGEST", h}, []any{"DIGEST"},
			[]any{"JWT", tok}, h, []any{"DIGEST", []any{"SHA-256", h[:62]}}, []any{"DIGEST", []any{"SHA-256", ""}}, []any{"DIGEST", []any{"SHA-256", h, h}}, map[string]any{"DIGEST": h},
		}).Draw(rt, "value")
	case "devicesSwapped":
		b.body()
		devs := map[string]string{}
		for j, d := range b.devices {
			devs[b.names[(j+1)%len(b.names)]] = d.String()
		}
		b.raw, _ = json.Marshal([]any{[]any{"JWT", b.overall.String()}, devs})
	case "shape":
		good := b.body()
		var parts []json.RawMessage
		json.Unmarshal(good, &parts)
		b.raw = rapid.SampledFrom([][]byte{
			[]byte("null"), []byte("[]"), []byte("{}"), []byte(`"x"`), nil, []byte("[[],{}]"), []byte(`[["JWT"],{}]`),
			[]byte(`[["jwt",` + strconv.Quote(b.overall.String()) + `],` + string(parts[1]) + `]`),
			[]byte(`[` + string(parts[1]) + `,` + string(parts[0]) + `]`),
			[]byte(`[` + string(parts[0]) + `]`),
			[]byte(`[` + string(parts[0]) + `,` + string(parts[1]) + `,{}]`),
			[]byte(`[` + string(parts[0]) + `,[]]`),
			[]byte(`[` + string(parts[0]) + `,{"` + b.names[0] + `":7}]`),
			[]byte(`{"detail":"The evidence is not valid"}`),
			good[:len(good)/2],
		}).Draw(rt, "body")
		if b.raw == nil {
			b.raw = []byte{}
		}
	case "status":
		b.body()
	}
	return fault
}

func TestPBTNRASVerifiesOnlyWhenEveryCheckHolds(t *testing.T) {
	f := pbtNewNRAS(t)
	passes, refusals := 0, map[string]int{}
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtNRASBase(rt, f)
		fault := ""
		status := 200
		switch rapid.SampledFrom([]string{"none", "gpuClaims", "gpuClaims", "switchClaims", "gpuBundle", "switchBundle", "jwks"}).Draw(rt, "where") {
		case "gpuClaims":
			i := rapid.IntRange(0, len(w.gpu.devices)-1).Draw(rt, "card")
			fault = "gpu claims: " + pbtBreakClaims(rt, w.gpu.devices[i], "gpu", w.nonce, f)
		case "switchClaims":
			if w.sw != nil {
				i := rapid.IntRange(0, len(w.sw.devices)-1).Draw(rt, "switch")
				fault = "switch claims: " + pbtBreakClaims(rt, w.sw.devices[i], "switch", w.nonce, f)
			}
		case "gpuBundle":
			fault = "gpu bundle: " + pbtBreakBundle(rt, w.gpu, w.nonce, f)
			if strings.HasSuffix(fault, "status") {
				status = rapid.SampledFrom([]int{201, 204, 400, 401, 403, 404, 422}).Draw(rt, "status")
			}
		case "switchBundle":
			if w.sw != nil {
				fault = "switch bundle: " + pbtBreakBundle(rt, w.sw, w.nonce, f)
				if strings.HasSuffix(fault, "status") {
					fault = ""
				}
			}
		case "jwks":
			kind := rapid.SampledFrom([]string{"foreign", "selfsigned", "expired", "p256", "otherkey", "garbage", "notbase64", "empty", "notJSON", "noKid", "noX5c", "status"}).Draw(rt, "jwks")
			fault = "jwks: " + kind
			switch kind {
			case "empty":
				w.jwks = []byte(`{"keys":[]}`)
			case "notJSON":
				w.jwks = rapid.SampledFrom([][]byte{[]byte("x"), []byte("[]"), []byte(`{"keys":{}}`), []byte(`{"keys":[7]}`), {}}).Draw(rt, "body")
			case "noKid":
				w.jwks = []byte(`{"keys":[{"kid":"","x5c":["` + f.x5c["good"] + `"]}]}`)
			case "noX5c":
				w.jwks = []byte(`{"keys":[{"kid":"` + f.kid + `","x5c":[]},{"kid":"` + f.kid + `"}]}`)
			case "status":
				w.jwksAt = rapid.SampledFrom([]int{201, 400, 403, 404}).Draw(rt, "status")
			default:
				w.jwks = f.jwks(kind)
			}
		}
		w.serve()
		if status != 200 {
			f.answer(nrasAttest, status, w.gpu.body())
		}
		v, err := f.nras.Verify(context.Background(), w.col, w.nonce)
		if fault != "" {
			if err == nil {
				rt.Fatalf("with the fault %q NVIDIA's answer verifies: %+v", fault, v)
			}
			refusals[strings.SplitN(fault, ":", 2)[0]]++
			return
		}
		if err != nil {
			rt.Fatalf("an answer in which every check holds is refused: %v", err)
		}
		passes++
		if v.By != "NVIDIA" || len(v.Cards) != len(w.col.Evidences) || len(v.Switches) != len(w.col.Switches) || len(v.SwitchPDIs) != len(v.Cards) {
			rt.Fatalf("verdict %+v for %d card(s) and %d NVSwitch(es)", v, len(w.col.Evidences), len(w.col.Switches))
		}
		for i, c := range v.Cards {
			cl := w.gpu.devices[i].claims
			if c.Model != cl["hwmodel"] || c.Serial != cl["ueid"] || c.Driver != cl["x-nvidia-gpu-driver-version"] || c.VBIOS != cl["x-nvidia-gpu-vbios-version"] {
				rt.Fatalf("card %d: %+v is not what its signed token says", i, c)
			}
		}
		for i, s := range v.Switches {
			cl := w.sw.devices[i].claims
			if s.Model != cl["hwmodel"] || s.Serial != cl["ueid"] || s.PDI != cl["x-nvidia-switch-pdi"] || s.BIOS != cl["x-nvidia-switch-bios-version"] {
				rt.Fatalf("NVSwitch %d: %+v is not what its signed token says", i, s)
			}
		}
		reqs := f.asked(nrasAttest)
		if len(reqs) != 1 {
			rt.Fatalf("%d request(s) for the GPUs", len(reqs))
		}
		var sent nrasRequest
		if err := json.Unmarshal(reqs[0], &sent); err != nil || sent.Nonce != hex.EncodeToString(w.nonce) || sent.Arch != "HOPPER" || sent.ClaimsVersion != "3.0" || len(sent.EvidenceList) != len(w.col.Evidences) {
			rt.Fatalf("the request sent: %s (%v)", reqs[0], err)
		}
		for i, e := range sent.EvidenceList {
			if e.Evidence != w.col.Evidences[i].Evidence || e.Certificate != w.col.Evidences[i].Certificate {
				rt.Fatalf("evidence %d sent is not the TD's", i)
			}
		}
		if got := len(f.asked(nrasSwitch)); (got == 1) != (len(w.col.Switches) > 0) || got > 1 {
			rt.Fatalf("%d request(s) for %d NVSwitch(es)", got, len(w.col.Switches))
		}
		gpu := &proto.GPU{Count: len(w.col.Evidences), Model: "hopper", CC: proto.GPUOn, Devtools: proto.GPUOff, NVSwitches: len(w.col.Switches)}
		if gpu.NVSwitches > 0 {
			gpu.CC = proto.GPUPPCIe
		}
		r, err := Check(context.Background(), f.nras, Want{Policy: "pbt", Count: gpu.Count, Model: "h100", NVSwitches: gpu.NVSwitches}, w.col.Marshal(), gpu, w.nonce, true)
		if err != nil || r.Count != gpu.Count || r.Model != "h100" || r.By != "NVIDIA" {
			rt.Fatalf("Check through NVIDIA's service: %v %+v", err, r)
		}
		if _, err := Check(context.Background(), f.nras, Want{Policy: "pbt", Count: gpu.Count, Model: "h100", NVSwitches: gpu.NVSwitches}, w.col.Marshal(), gpu, append(slices.Clone(w.nonce[:31]), w.nonce[31]^0x80), true); err == nil {
			rt.Fatal("Check through NVIDIA's service for another nonce passes")
		}
	})
	t.Logf("verified %d answer(s); refused by fault site: %v", passes, refusals)
}

func TestPBTNRASAnswerForOtherNonceRefused(t *testing.T) {
	f := pbtNewNRAS(t)
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtNRASBase(rt, f)
		w.serve()
		asked := pbtNonceGen().Draw(rt, "askedNonce")
		for i := range w.col.Evidences {
			w.col.Evidences[i].Nonce = hex.EncodeToString(asked)
		}
		for i := range w.col.Switches {
			w.col.Switches[i].Nonce = hex.EncodeToString(asked)
		}
		_, err := f.nras.Verify(context.Background(), w.col, asked)
		if (err == nil) != bytes.Equal(asked, w.nonce) {
			rt.Fatalf("NVIDIA's tokens are for %x; asked with %x: %v", w.nonce, asked, err)
		}
	})
}

func TestPBTVerifyJWTSingleByteChange(t *testing.T) {
	f := pbtNewNRAS(t)
	keys := map[string]*ecdsa.PublicKey{f.kid: &f.key.PublicKey}
	rapid.Check(t, func(rt *rapid.T) {
		nonce := pbtNonceGen().Draw(rt, "nonce")
		tok := f.gpuToken(nonce, 0, "GH100", nil).String()
		now := time.Now()
		var claims json.RawMessage
		if err := verifyJWT(tok, keys, nrasIssuer, now, &claims); err != nil {
			rt.Fatalf("a good token: %v", err)
		}
		b := []byte(tok)
		switch rapid.SampledFrom([]string{"set", "set", "insert", "delete", "truncate", "append"}).Draw(rt, "mutation") {
		case "set":
			i := rapid.IntRange(0, len(b)-1).Draw(rt, "at")
			b[i] = rapid.Byte().Draw(rt, "byte")
		case "insert":
			i := rapid.IntRange(0, len(b)).Draw(rt, "at")
			b = slices.Insert(b, i, rapid.Byte().Draw(rt, "byte"))
		case "delete":
			i := rapid.IntRange(0, len(b)-1).Draw(rt, "at")
			b = slices.Delete(b, i, i+1)
		case "truncate":
			b = b[:rapid.IntRange(0, len(b)-1).Draw(rt, "len")]
		case "append":
			b = append(b, rapid.SliceOfN(rapid.Byte(), 1, 8).Draw(rt, "bytes")...)
		}
		if string(b) == tok {
			return
		}
		var got json.RawMessage
		if err := verifyJWT(string(b), keys, nrasIssuer, now, &got); err == nil {
			sigOnly := strings.HasPrefix(string(b), tok[:strings.LastIndex(tok, ".")+1])
			if sigOnly && strings.NewReplacer("\r", "", "\n", "").Replace(string(b)) == tok {
				rt.Skip("CR or LF inside the signature's base64: the same signature")
			}
			rt.Fatalf("the token changed (only in its signature part: %v) and verifies:\n%q\n%q", sigOnly, tok, b)
		}
	})
}

func TestPBTVerifyJWTArbitraryInput(t *testing.T) {
	f := pbtNewNRAS(t)
	keys := map[string]*ecdsa.PublicKey{f.kid: &f.key.PublicKey}
	part := rapid.OneOf(
		rapid.Custom(func(rt *rapid.T) string { return pbtB64(rapid.SliceOfN(rapid.Byte(), 0, 120).Draw(rt, "raw")) }),
		rapid.SampledFrom([]string{"", "e30", pbtB64([]byte(`{"alg":"ES384","kid":"nv-eat-kid-pbt"}`)), pbtB64([]byte(`{"alg":"none"}`)), pbtB64([]byte(`null`)), pbtB64([]byte(`[]`)),
			pbtB64([]byte(`{"alg":7,"kid":[]}`)), pbtB64([]byte(`{"iss":"https://nras.attestation.nvidia.com","exp":1e400}`)), pbtB64([]byte(`{"iss":"https://nras.attestation.nvidia.com","exp":99999999999}`)),
			pbtB64(make([]byte, 96)), pbtB64(bytes.Repeat([]byte{0xff}, 96)), "=", "*"}),
		rapid.String(),
	)
	rapid.Check(t, func(rt *rapid.T) {
		tok := strings.Join(rapid.SliceOfN(part, 0, 5).Draw(rt, "parts"), ".")
		var claims map[string]any
		if err := verifyJWT(tok, keys, nrasIssuer, time.Now(), &claims); err == nil {
			rt.Fatalf("%q verifies", tok)
		}
		if err := checkDigest(json.RawMessage(rapid.OneOf(rapid.Just(tok), rapid.Just(`["DIGEST",["SHA-256",""]]`), rapid.Just(`["DIGEST",["SHA-256",null]]`), rapid.Just(`[]`), rapid.Just(``)).Draw(rt, "submod")), tok); err == nil {
			rt.Fatalf("checkDigest accepts a digest that is not the token's")
		}
	})
}

func TestPBTJWTTimes(t *testing.T) {
	f := pbtNewNRAS(t)
	keys := map[string]*ecdsa.PublicKey{f.kid: &f.key.PublicKey}
	base := time.Now().Unix()
	num := func(label string) *rapid.Generator[any] {
		return rapid.OneOf(
			rapid.Custom(func(rt *rapid.T) any { return base + rapid.Int64Range(-200, 200).Draw(rt, label+"Near") }),
			rapid.Custom(func(rt *rapid.T) any {
				return float64(base) + rapid.Float64Range(-200, 200).Draw(rt, label+"Fraction")
			}),
			rapid.Custom(func(rt *rapid.T) any { return rapid.Int64Range(-1e15, 1e15).Draw(rt, label+"Far") }),
			rapid.Just[any](nil),
		)
	}
	sec := func(v any) (float64, bool) {
		switch x := v.(type) {
		case int64:
			return float64(x), true
		case float64:
			return math.Trunc(x), true
		}
		return 0, false
	}
	rapid.Check(t, func(rt *rapid.T) {
		claims := map[string]any{"iss": nrasIssuer}
		vals := map[string]any{}
		for _, k := range []string{"exp", "nbf", "iat"} {
			if v := num(k).Draw(rt, k); v != nil {
				claims[k], vals[k] = v, v
			}
		}
		now := time.Unix(base+rapid.Int64Range(-100, 100).Draw(rt, "now"), rapid.Int64Range(0, 999999999).Draw(rt, "nowNanos"))
		nowF := float64(now.Unix()) + float64(now.Nanosecond())/1e9
		exp, hasExp := sec(vals["exp"])
		want := hasExp && nowF <= exp+60
		for _, k := range []string{"nbf", "iat"} {
			if v, ok := sec(vals[k]); ok && nowF+60 < v {
				want = false
			}
		}
		edge := false
		for _, k := range []string{"exp", "nbf", "iat"} {
			if v, ok := sec(vals[k]); ok && (math.Abs(nowF-v-60) < 1e-3 || math.Abs(nowF+60-v) < 1e-3) {
				edge = true
			}
		}
		tok := pbtJWT(f.key, map[string]any{"alg": "ES384", "kid": f.kid}, claims)
		var got map[string]any
		err := verifyJWT(tok, keys, nrasIssuer, now, &got)
		if (err == nil) != want && !edge {
			rt.Fatalf("at %v a token with exp %v nbf %v iat %v: %v, want accepted %v", nowF, vals["exp"], vals["nbf"], vals["iat"], err, want)
		}
	})
}

func TestPBTNRASArbitraryAnswers(t *testing.T) {
	f := pbtNewNRAS(t)
	body := rapid.OneOf(
		rapid.SliceOfN(rapid.Byte(), 0, 200),
		rapid.Custom(func(rt *rapid.T) []byte {
			return []byte(rapid.SampledFrom([]string{"", "null", "[]", "{}", "[[],{}]", `[["JWT",""],{}]`, `[["JWT","a.b.c"],{"GPU-0":"a.b.c"}]`, `[["JWT",7],{"GPU-0":null}]`, `[null,null]`,
				`{"keys":null}`, `{"keys":[{"kid":"k","x5c":[""]}]}`, `{"keys":[{"kid":"k","x5c":["AAAA","AAAA"]}]}`, `{"keys":[null]}`, `{"keys":[{"kid":7}]}`,
				strings.Repeat("[", 50000), strings.Repeat(`{"keys":`, 20000)}).Draw(rt, "text"))
		}),
	)
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtNRASBase(rt, f)
		w.serve()
		status := func(label string) int {
			return rapid.SampledFrom([]int{200, 200, 200, 201, 400, 404}).Draw(rt, label)
		}
		which := rapid.SampledFrom([]string{nrasKeys, nrasAttest, nrasSwitch}).Draw(rt, "endpoint")
		if which == nrasSwitch && w.sw == nil {
			which = nrasAttest
		}
		b := body.Draw(rt, "body")
		f.answer(which, status("status"), b)
		v, err := f.nras.Verify(context.Background(), w.col, w.nonce)
		if err == nil {
			rt.Fatalf("NVIDIA's %s answered %q and the evidence verifies: %+v", which, b, v)
		}
	})
}

func TestPBTNRASOversizedAnswer(t *testing.T) {
	f := pbtNewNRAS(t)
	big := append([]byte(`{"keys":[],"pad":"`), bytes.Repeat([]byte("x"), maxNRASResponse)...)
	big = append(big, `"}`...)
	f.answer(nrasKeys, 200, big)
	if _, err := f.nras.keys(context.Background()); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("an answer of %d bytes: %v", len(big), err)
	}
}
