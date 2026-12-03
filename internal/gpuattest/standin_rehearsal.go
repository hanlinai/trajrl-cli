//go:build rehearsal

package gpuattest

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const (
	standInLabel = "tdx-sandbox gpu stand-in v1"
	standInKey   = "271e119361b370a9e8ee1c78e3b84fa0701d22374c82f5ba97f361a1212989b3"
	StandInBy    = "the stand-in key of sandbox-gpu-standin, NOT by NVIDIA (REHEARSAL, NOT FOR ANY REAL USE)"
)

type StandIn struct{}

func init() { chipOf["standin"] = "standin" }

type standInClaims struct {
	StandIn    string   `json:"standin"`
	Nonce      string   `json:"nonce"`
	Model      string   `json:"model"`
	Serial     string   `json:"serial"`
	Driver     string   `json:"driver"`
	VBIOS      string   `json:"vbios"`
	BIOS       string   `json:"bios"`
	Debug      string   `json:"dbgstat"`
	SwitchPDIs []string `json:"switch_pdis"`
	PDI        string   `json:"pdi"`
	GPUPDIs    []string `json:"gpu_pdis"`
}

func standInCheck(what string, i int, d Device, nonce []byte) (*standInClaims, error) {
	pub, _ := hex.DecodeString(standInKey)
	b, err := base64.StdEncoding.DecodeString(d.Evidence)
	sig, serr := base64.StdEncoding.DecodeString(d.Certificate)
	if err != nil || serr != nil || !ed25519.Verify(ed25519.PublicKey(pub), b, sig) {
		return nil, fmt.Errorf("%s %d: the signature of sandbox-gpu-standin does not verify over its evidence", what, i)
	}
	var cl standInClaims
	if json.Unmarshal(b, &cl) != nil || cl.StandIn != standInLabel {
		return nil, fmt.Errorf("%s %d: not the evidence of sandbox-gpu-standin", what, i)
	}
	if !nonceIs(cl.Nonce, nonce) {
		return nil, fmt.Errorf("%s %d: the evidence of sandbox-gpu-standin is for another nonce", what, i)
	}
	if cl.Debug != "disabled" {
		return nil, fmt.Errorf("%s %d: the evidence of sandbox-gpu-standin says debug is %.20q", what, i, cl.Debug)
	}
	if cl.Model != d.Arch {
		return nil, fmt.Errorf("%s %d: the evidence of sandbox-gpu-standin is for model %.40q, not %.40q", what, i, cl.Model, d.Arch)
	}
	return &cl, nil
}

func (StandIn) Verify(_ context.Context, c *Collected, nonce []byte) (*Verdict, error) {
	v := &Verdict{By: StandInBy}
	for i, d := range c.Evidences {
		cl, err := standInCheck("card", i, d, nonce)
		if err != nil {
			return nil, err
		}
		v.Cards = append(v.Cards, Card{Model: cl.Model, Serial: cl.Serial, Driver: cl.Driver, VBIOS: cl.VBIOS})
		v.SwitchPDIs = append(v.SwitchPDIs, cl.SwitchPDIs)
	}
	for i, d := range c.Switches {
		cl, err := standInCheck("NVSwitch", i, d, nonce)
		if err != nil {
			return nil, err
		}
		v.Switches = append(v.Switches, Switch{Model: cl.Model, Serial: cl.Serial, BIOS: cl.BIOS, PDI: cl.PDI, GPUPDIs: cl.GPUPDIs})
	}
	return v, nil
}
