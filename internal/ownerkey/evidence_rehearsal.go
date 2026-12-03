//go:build rehearsal

// REHEARSAL ONLY. NOT FOR ANY REAL USE.
//
// This file exists only in a binary built with the Go build tag "rehearsal"
// (go build -tags rehearsal), which tests/rehearsal.sh -owner-keys builds
// into its work directory and nothing ships. A normal build does not
// contain it: evidence.go stands in its place, and no flag or setting there
// reaches this code (TestBuildTagDefaultHasNoRehearsal).
//
// The emulated rehearsal's guests are not TDs and have no quote: the
// dev-insecure boot (internal/guest, BootConfig.DevInsecure) offers evidence
// of mode proto.ModeDev with an empty quote. Once AllowUnattestedRehearsal
// is called, such evidence is accepted and the disk secret is released
// marked proto.ModeDev, WITHOUT ATTESTATION. Everything else of the unlock
// (the owner's record, boot epochs, first boot, host key pinning) is the
// normal one, which is what the rehearsal exercises.

package ownerkey

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/hanlinai/trajrl-cli/internal/attest"
	"github.com/hanlinai/trajrl-cli/internal/gpuattest"
	"github.com/hanlinai/trajrl-cli/internal/proto"
)

var unattestedRehearsal atomic.Bool

// AllowUnattestedRehearsal makes every Unlock of this process accept a TD
// that offers no quote (proto.ModeDev). REHEARSAL ONLY: it exists only in a
// binary built with the tag "rehearsal".
func AllowUnattestedRehearsal() { unattestedRehearsal.Store(true) }

func (u *Unlock) checkEvidence(ev *proto.Msg, nonce, exporter []byte) (string, *attest.Result, *gpuattest.Result, error) {
	tamperGPU(ev)
	if ev.Mode != proto.ModeDev || !unattestedRehearsal.Load() {
		return u.verifyEvidence(ev, nonce, exporter)
	}
	// Development-mode evidence carries nothing to check; a quote with it
	// would mean that the guest and this tool disagree on the mode.
	if len(ev.Quote) != 0 {
		return "", nil, nil, errors.New("the TD offered development-mode evidence with a quote in it")
	}
	want := rehearsalWant(u.Verifier, len(ev.GPUEvidence) > 0 || ev.GPU != nil)
	want.Any = u.AnyGPU
	gpu, err := gpuattest.Check(context.Background(), gpuattest.StandIn{}, want, ev.GPUEvidence, ev.GPU, nonce, false)
	if err != nil {
		return proto.ModeDev, nil, nil, err
	}
	return proto.ModeDev, nil, gpu, nil
}

func rehearsalWant(v attest.Verifier, gpu bool) gpuattest.Want {
	t, ok := v.(*attest.TDX)
	if !ok || t.Policy == nil {
		return gpuattest.Want{}
	}
	pick := t.Policy
	for _, p := range append([]*attest.Policy{t.Policy}, t.Also...) {
		if p != nil && (p.GPUs > 0) == gpu {
			pick = p
			break
		}
	}
	return gpuattest.Want{Policy: pick.Name, Count: pick.GPUs, Model: pick.GPUModel, NVSwitches: pick.NVSwitches}
}

const tamperEnv = "TRAJRL_REHEARSAL_GPU_TAMPER"

func tamperGPU(ev *proto.Msg) {
	how := os.Getenv(tamperEnv)
	if how == "" {
		return
	}
	switch how {
	case "drop":
		ev.GPUEvidence = nil
	case "flip", "flip-nvswitch", "drop-nvswitch":
		c, err := gpuattest.Parse(ev.GPUEvidence)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %s=%s: no GPU evidence to change (%v)\n", Tool, tamperEnv, how, err)
			return
		}
		devs := c.Evidences
		switch {
		case how == "drop-nvswitch":
			c.Switches = nil
		case how == "flip-nvswitch" && len(c.Switches) == 0:
			fmt.Fprintf(os.Stderr, "%s: %s=%s: no NVSwitch evidence to change\n", Tool, tamperEnv, how)
			return
		case how == "flip-nvswitch":
			devs = c.Switches
		}
		if how != "drop-nvswitch" {
			b, _ := base64.StdEncoding.DecodeString(devs[0].Evidence)
			if len(b) > 0 {
				b[len(b)/2] ^= 1
			}
			devs[0].Evidence = base64.StdEncoding.EncodeToString(b)
		}
		ev.GPUEvidence = c.Marshal()
	default:
		fmt.Fprintf(os.Stderr, "%s: %s=%q is none of flip, drop, flip-nvswitch, drop-nvswitch: ignored\n", Tool, tamperEnv, how)
		return
	}
	fmt.Fprintf(os.Stderr, "%s: *** %s=%s: the TD's GPU evidence was changed after it arrived. NOT FOR ANY REAL USE ***\n", Tool, tamperEnv, how)
}
