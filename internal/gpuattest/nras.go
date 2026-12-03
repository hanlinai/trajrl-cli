package gpuattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

const (
	DefaultNRAS     = "https://nras.attestation.nvidia.com"
	nrasAttest      = "/v4/attest/gpu"
	nrasSwitch      = "/v4/attest/switch"
	nrasKeys        = "/.well-known/jwks.json"
	claimsVersion   = "3.0"
	jwtLeeway       = 60 * time.Second
	maxNRASResponse = 8 << 20
	nrasIssuer      = DefaultNRAS
)

const nrasIntermediates = `-----BEGIN CERTIFICATE-----
MIIDjjCCAxWgAwIBAgIUX+djej7sXIvcZ8Ym8KJF8WsI3UMwCgYIKoZIzj0EAwMw
VjELMAkGA1UEBhMCVVMxGzAZBgNVBAoMEk5WSURJQSBDb3Jwb3JhdGlvbjEqMCgG
A1UEAwwhTlZJRElBIEF0dGVzdGF0aW9uIFNlcnZpY2UgQ0EgMDAxMB4XDTI1MTIw
ODAwMDAwMFoXDTI5MTIwODAwMDAwMFowZDE4MDYGA1UEAwwvTlZJRElBIEF0dGVz
dGF0aW9uIFNlcnZpY2UgR1BVIEludGVybWVkaWF0ZSAwMDQxGzAZBgNVBAoMEk5W
SURJQSBDb3Jwb3JhdGlvbjELMAkGA1UEBhMCVVMwggEiMA0GCSqGSIb3DQEBAQUA
A4IBDwAwggEKAoIBAQDCmOUQzlKU+iKzdXwJZBpjIwkO2ZhrbeevIScmqL6QdkZM
dj9FKxFResOdPoJA0IxMDwYFMy87MIJYV/hRAo9ut6q0OZiZwPFSfxqN+ZcDyFMk
YEnHvMgFaSuYxMiNWm9WcOcOih8FdX0s8qmkHq+NM48l8R7VNhX0HB2IZ2mxp4nH
/dxpFcbpRavaECEvLqbUSvSNAmg+xNCCVsihKPF/rksGZK1wky6E8HcydYxydK2M
P95dc5Ovqq80COxCPgsjgUN/JT9Gr9iNXaof9W2ZKqasCjADRfITS7N9SQsp7Jv6
UudT5tFbFKp7gCKwpjjUgQEUo3JkWTHiBuRrBZWFAgMBAAGjgecwgeQwDwYDVR0T
AQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwSAYDVR0fBEEwPzA9oDugOYY3aHR0
cDovL2NybC5uZGlzLm52aWRpYS5jb20vY3JsLW5yYXMvbnYtbnJhcy1sMS1yb290
LmNybDA3BggrBgEFBQcBAQQrMCkwJwYIKwYBBQUHMAGGG2h0dHA6Ly9vY3NwLm5k
aXMubnZpZGlhLmNvbTAdBgNVHQ4EFgQU+qgA049NpzpcZ2zfUTukavKMrt0wHwYD
VR0jBBgwFoAUvgpv7XnCSKqKNwsm9oU3MWxyBL8wCgYIKoZIzj0EAwMDZwAwZAIw
EaF8qbwlAoAWNm7WNnqdECSs9uQxqQkl1eQLKJIVEC+XsHTL2SGBrbUGlLX89zf/
AjAL0Xav/uW7dMhqSqqE86RiojGbZR5jRNtWAJIw/YH9yBAJ5ktCAqSSfrJ4qjzf
48U=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIC4jCCAmegAwIBAgIUUA5gzr8tQT0EoBlM29wXhOqPYzIwCgYIKoZIzj0EAwMw
VjELMAkGA1UEBhMCVVMxGzAZBgNVBAoMEk5WSURJQSBDb3Jwb3JhdGlvbjEqMCgG
A1UEAwwhTlZJRElBIEF0dGVzdGF0aW9uIFNlcnZpY2UgQ0EgMDAxMB4XDTI2MTAw
ODAwMDAwMFoXDTMwMTAwODAwMDAwMFowZDE4MDYGA1UEAwwvTlZJRElBIEF0dGVz
dGF0aW9uIFNlcnZpY2UgR1BVIEludGVybWVkaWF0ZSAwMDUxGzAZBgNVBAoMEk5W
SURJQSBDb3Jwb3JhdGlvbjELMAkGA1UEBhMCVVMwdjAQBgcqhkjOPQIBBgUrgQQA
IgNiAATQp9Q+gScoaTQJ/NNrEi7gGYQkkQoCas87/f0mbC0pzHhbBY1TsYbcRV+C
JgA4j1vguKu+PfZMAhmmk+q0QqDFZjgOdLXD4QyfHA9a8J94Ya9lxdbiDVCrBhre
V+5m3rejgecwgeQwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwSAYD
VR0fBEEwPzA9oDugOYY3aHR0cDovL2NybC5uZGlzLm52aWRpYS5jb20vY3JsLW5y
YXMvbnYtbnJhcy1sMS1yb290LmNybDA3BggrBgEFBQcBAQQrMCkwJwYIKwYBBQUH
MAGGG2h0dHA6Ly9vY3NwLm5kaXMubnZpZGlhLmNvbTAdBgNVHQ4EFgQUgoIlnImh
SWPJeddVjBGaSfESoVowHwYDVR0jBBgwFoAUvgpv7XnCSKqKNwsm9oU3MWxyBL8w
CgYIKoZIzj0EAwMDaQAwZgIxAPnYkYQNCuVVW4lie+m5+upg8HYyvFYzYq7c5P6I
as2FVmbSIyX29DHHyLRV4iVntAIxAP0CwaKo6eRNz7dQuJwpYsIaVq7xtl8xWreB
l9u7KFkj6kB5RXK5IjfUN4zQOStG8A==
-----END CERTIFICATE-----
`

var nrasRoots = func() *x509.CertPool {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM([]byte(nrasIntermediates)) {
		panic("gpuattest: NVIDIA's pinned certificates do not parse")
	}
	return p
}()

type NRAS struct {
	URL    string
	Client *http.Client
}

func (n *NRAS) base() string {
	if n.URL != "" {
		return strings.TrimRight(n.URL, "/")
	}
	return DefaultNRAS
}

func (n *NRAS) client() *http.Client {
	if n.Client != nil {
		return n.Client
	}
	return http.DefaultClient
}

type nrasEvidence struct {
	Evidence    string `json:"evidence"`
	Certificate string `json:"certificate"`
}

type nrasRequest struct {
	Nonce         string         `json:"nonce"`
	Arch          string         `json:"arch"`
	EvidenceList  []nrasEvidence `json:"evidence_list"`
	ClaimsVersion string         `json:"claims_version"`
}

type certChain struct {
	Status string `json:"x-nvidia-cert-status"`
	OCSP   string `json:"x-nvidia-cert-ocsp-status"`
}

type overallClaims struct {
	Result  *bool                      `json:"x-nvidia-overall-att-result"`
	Nonce   string                     `json:"eat_nonce"`
	Submods map[string]json.RawMessage `json:"submods"`
}

type gpuClaims struct {
	Measres    string     `json:"measres"`
	Dbgstat    string     `json:"dbgstat"`
	Secboot    *bool      `json:"secboot"`
	NonceMatch *bool      `json:"x-nvidia-gpu-attestation-report-nonce-match"`
	ArchCheck  *bool      `json:"x-nvidia-gpu-arch-check"`
	Nonce      string     `json:"eat_nonce"`
	HWModel    string     `json:"hwmodel"`
	UEID       string     `json:"ueid"`
	Driver     string     `json:"x-nvidia-gpu-driver-version"`
	VBIOS      string     `json:"x-nvidia-gpu-vbios-version"`
	Report     *certChain `json:"x-nvidia-gpu-attestation-report-cert-chain"`
	DriverRIM  *certChain `json:"x-nvidia-gpu-driver-rim-cert-chain"`
	VBIOSRIM   *certChain `json:"x-nvidia-gpu-vbios-rim-cert-chain"`
	SwitchPDIs []string   `json:"x-nvidia-gpu-switch-pdis"`
}

type flag bool

func (f *flag) UnmarshalJSON(b []byte) error {
	*f = string(b) == "true" || string(b) == `"true"`
	return nil
}

type switchClaims struct {
	Measres    string     `json:"measres"`
	Dbgstat    string     `json:"dbgstat"`
	Secboot    *bool      `json:"secboot"`
	NonceMatch *bool      `json:"x-nvidia-switch-attestation-report-nonce-match"`
	ArchCheck  flag       `json:"x-nvidia-switch-arch-check"`
	Nonce      string     `json:"eat_nonce"`
	HWModel    string     `json:"hwmodel"`
	UEID       string     `json:"ueid"`
	BIOS       string     `json:"x-nvidia-switch-bios-version"`
	Report     *certChain `json:"x-nvidia-switch-attestation-report-cert-chain"`
	BIOSRIM    *certChain `json:"x-nvidia-switch-bios-rim-cert-chain"`
	PDI        string     `json:"x-nvidia-switch-pdi"`
	GPUPDIs    []string   `json:"x-nvidia-switch-gpu-pdis"`
}

func isTrue(b *bool) bool { return b != nil && *b }

func nonceIs(s string, nonce []byte) bool {
	b, err := hex.DecodeString(s)
	return err == nil && bytes.Equal(b, nonce)
}

type chainOf struct {
	what  string
	chain *certChain
}

func checkClaims(nonce []byte, measres, dbgstat string, secboot, nonceMatch *bool, tokNonce string, arch bool, chains ...chainOf) error {
	switch {
	case measres != "success":
		return fmt.Errorf("its measurements do not match NVIDIA's reference values (measres %.40q)", measres)
	case dbgstat != "disabled":
		return fmt.Errorf("debug is not off (dbgstat %.40q)", dbgstat)
	case !isTrue(secboot):
		return errors.New("secure boot is not on (secboot)")
	case !isTrue(nonceMatch):
		return errors.New("its attestation report does not carry this session's nonce")
	case !nonceIs(tokNonce, nonce):
		return fmt.Errorf("NVIDIA's token is for another nonce (%.80q)", tokNonce)
	case !arch:
		return errors.New("it is not of the architecture its evidence names")
	}
	for _, c := range chains {
		if c.chain == nil || c.chain.Status != "valid" || c.chain.OCSP != "good" {
			st, ocsp := "absent", "absent"
			if c.chain != nil {
				st, ocsp = c.chain.Status, c.chain.OCSP
			}
			return fmt.Errorf("the certificate chain of its %s is not valid and unrevoked (status %.20q, OCSP %.20q)", c.what, st, ocsp)
		}
	}
	return nil
}

func (g *gpuClaims) check(nonce []byte) error {
	return checkClaims(nonce, g.Measres, g.Dbgstat, g.Secboot, g.NonceMatch, g.Nonce, isTrue(g.ArchCheck),
		chainOf{"attestation report", g.Report}, chainOf{"driver's reference values", g.DriverRIM}, chainOf{"VBIOS's reference values", g.VBIOSRIM})
}

func (s *switchClaims) check(nonce []byte) error {
	return checkClaims(nonce, s.Measres, s.Dbgstat, s.Secboot, s.NonceMatch, s.Nonce, bool(s.ArchCheck),
		chainOf{"attestation report", s.Report}, chainOf{"BIOS's reference values", s.BIOSRIM})
}

func (n *NRAS) Verify(ctx context.Context, c *Collected, nonce []byte) (*Verdict, error) {
	keys, err := n.keys(ctx)
	if err != nil {
		return nil, err
	}
	toks, ok, err := n.attest(ctx, nrasAttest, "GPU", c.Evidences, nonce, keys)
	if err != nil {
		return nil, err
	}
	v := &Verdict{By: "NVIDIA"}
	for i, tok := range toks {
		var g gpuClaims
		if err := json.Unmarshal(tok, &g); err != nil {
			return nil, fmt.Errorf("GPU-%d: NVIDIA's token: %w", i, err)
		}
		if err := g.check(nonce); err != nil {
			return nil, fmt.Errorf("GPU-%d (%s, serial %s): %w", i, g.HWModel, g.UEID, err)
		}
		v.Cards = append(v.Cards, Card{Model: g.HWModel, Serial: g.UEID, Driver: g.Driver, VBIOS: g.VBIOS})
		v.SwitchPDIs = append(v.SwitchPDIs, g.SwitchPDIs)
	}
	if !ok {
		return nil, errors.New("NVIDIA's overall verdict on the GPUs is negative")
	}
	if len(c.Switches) == 0 {
		return v, nil
	}
	toks, ok, err = n.attest(ctx, nrasSwitch, "SWITCH", c.Switches, nonce, keys)
	if err != nil {
		return nil, fmt.Errorf("the NVSwitches: %w", err)
	}
	for i, tok := range toks {
		var s switchClaims
		if err := json.Unmarshal(tok, &s); err != nil {
			return nil, fmt.Errorf("SWITCH-%d: NVIDIA's token: %w", i, err)
		}
		if err := s.check(nonce); err != nil {
			return nil, fmt.Errorf("SWITCH-%d (%s, serial %s): %w", i, s.HWModel, s.UEID, err)
		}
		v.Switches = append(v.Switches, Switch{Model: s.HWModel, Serial: s.UEID, BIOS: s.BIOS, PDI: s.PDI, GPUPDIs: s.GPUPDIs})
	}
	if !ok {
		return nil, errors.New("NVIDIA's overall verdict on the NVSwitches is negative")
	}
	return v, nil
}

func (n *NRAS) attest(ctx context.Context, path, prefix string, devs []Device, nonce []byte, keys map[string]*ecdsa.PublicKey) ([]json.RawMessage, bool, error) {
	req := nrasRequest{Nonce: hex.EncodeToString(nonce), Arch: devs[0].Arch, ClaimsVersion: claimsVersion}
	for _, d := range devs {
		req.EvidenceList = append(req.EvidenceList, nrasEvidence{Evidence: d.Evidence, Certificate: d.Certificate})
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, false, err
	}
	raw, err := n.do(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, false, err
	}
	var bundle []json.RawMessage
	var overall []string
	var devices map[string]string
	if json.Unmarshal(raw, &bundle) != nil || len(bundle) != 2 || json.Unmarshal(bundle[0], &overall) != nil ||
		len(overall) != 2 || overall[0] != "JWT" || json.Unmarshal(bundle[1], &devices) != nil {
		return nil, false, fmt.Errorf("NVIDIA's answer is not a detached token bundle: %.200q", raw)
	}
	now := time.Now()
	var top overallClaims
	if err := verifyJWT(overall[1], keys, nrasIssuer, now, &top); err != nil {
		return nil, false, fmt.Errorf("NVIDIA's overall token: %w", err)
	}
	if !nonceIs(top.Nonce, nonce) {
		return nil, false, fmt.Errorf("NVIDIA's overall token is for another nonce (%.80q)", top.Nonce)
	}
	if len(devices) != len(devs) || len(top.Submods) != len(devs) {
		return nil, false, fmt.Errorf("NVIDIA's answer has %d device token(s) and %d digest(s) for %d device(s)", len(devices), len(top.Submods), len(devs))
	}
	var out []json.RawMessage
	for i := range devs {
		name := fmt.Sprintf("%s-%d", prefix, i)
		tok, ok := devices[name]
		if !ok {
			return nil, false, fmt.Errorf("NVIDIA's answer has no token for %s", name)
		}
		if err := checkDigest(top.Submods[name], tok); err != nil {
			return nil, false, fmt.Errorf("%s: %w", name, err)
		}
		var claims json.RawMessage
		if err := verifyJWT(tok, keys, nrasIssuer, now, &claims); err != nil {
			return nil, false, fmt.Errorf("%s: NVIDIA's token: %w", name, err)
		}
		out = append(out, claims)
	}
	return out, isTrue(top.Result), nil
}

func checkDigest(sub json.RawMessage, tok string) error {
	var outer []json.RawMessage
	var label string
	var d []string
	if json.Unmarshal(sub, &outer) != nil || len(outer) != 2 || json.Unmarshal(outer[0], &label) != nil || label != "DIGEST" ||
		json.Unmarshal(outer[1], &d) != nil || len(d) != 2 || (d[0] != "SHA-256" && d[0] != "SHA256") {
		return fmt.Errorf("NVIDIA's overall token holds no SHA-256 digest of its token (%.120q)", sub)
	}
	sum := sha256.Sum256([]byte(tok))
	if !strings.EqualFold(d[1], hex.EncodeToString(sum[:])) {
		return errors.New("its token is not the one NVIDIA's overall token names")
	}
	return nil
}

func b64url(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func verifyJWT(tok string, keys map[string]*ecdsa.PublicKey, iss string, now time.Time, claims any) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return errors.New("not a compact JWS")
	}
	hb, err := b64url(parts[0])
	if err != nil {
		return errors.New("its header is not base64url")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(hb, &h) != nil {
		return errors.New("its header is not JSON")
	}
	if h.Alg != "ES384" {
		return fmt.Errorf("signed with %.20q, not ES384", h.Alg)
	}
	k := keys[h.Kid]
	if k == nil {
		return fmt.Errorf("signed with the key %.120q, which NVIDIA does not publish", h.Kid)
	}
	sig, err := b64url(parts[2])
	if err != nil || len(sig) != 96 {
		return errors.New("its signature is not an ES384 signature")
	}
	digest := sha512.Sum384([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
		return errors.New("its signature does not verify with NVIDIA's published key")
	}
	pb, err := b64url(parts[1])
	if err != nil {
		return errors.New("its claims are not base64url")
	}
	var std struct {
		Iss string   `json:"iss"`
		Exp *float64 `json:"exp"`
		Nbf *float64 `json:"nbf"`
		Iat *float64 `json:"iat"`
	}
	if json.Unmarshal(pb, &std) != nil {
		return errors.New("its claims are not JSON")
	}
	at := func(f float64) time.Time { return time.Unix(int64(f), 0) }
	switch {
	case std.Iss != iss:
		return fmt.Errorf("issued by %.80q, not %s", std.Iss, iss)
	case std.Exp == nil || now.After(at(*std.Exp).Add(jwtLeeway)):
		return errors.New("it has expired")
	case std.Nbf != nil && now.Add(jwtLeeway).Before(at(*std.Nbf)):
		return errors.New("it is not valid yet")
	case std.Iat != nil && now.Add(jwtLeeway).Before(at(*std.Iat)):
		return errors.New("it was issued in the future")
	}
	return json.Unmarshal(pb, claims)
}

func (n *NRAS) keys(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	raw, err := n.do(ctx, http.MethodGet, nrasKeys, nil)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kid string   `json:"kid"`
			X5c []string `json:"x5c"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("NVIDIA's published keys are not a JWK set: %w", err)
	}
	cert := func(s string) *x509.Certificate {
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kid == "" || len(k.X5c) == 0 {
			continue
		}
		leaf := cert(k.X5c[0])
		if leaf == nil {
			continue
		}
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P384() {
			continue
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: nrasRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("NVIDIA publishes no P-384 signing key with a valid certificate from NVIDIA Attestation Service GPU Intermediate 004 or 005")
	}
	return out, nil
}

func (n *NRAS) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var last error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("%w (%v)", last, ctx.Err())
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, n.base()+path, rd)
		if err != nil {
			return nil, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := n.client().Do(req)
		if err != nil {
			last = fmt.Errorf("NVIDIA's attestation service at %s could not be reached: %w", n.base(), err)
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxNRASResponse+1))
		resp.Body.Close()
		switch {
		case err != nil:
			last = fmt.Errorf("NVIDIA's attestation service at %s: %w", n.base(), err)
			continue
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			last = fmt.Errorf("NVIDIA's attestation service at %s answered %s: %.200q", n.base(), resp.Status, b)
			continue
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("NVIDIA's attestation service at %s refused (%s): %.300q", n.base(), resp.Status, b)
		case len(b) > maxNRASResponse:
			return nil, fmt.Errorf("NVIDIA's attestation service at %s answered with more than %d bytes", n.base(), maxNRASResponse)
		}
		return b, nil
	}
	return nil, last
}
