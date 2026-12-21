package gpuattest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os/exec"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/proto"
)

const (
	Script         = "/run/tdx-sandbox/gpu-evidence"
	CollectTimeout = 90 * time.Second
)

type Collected struct {
	Evidences     []Device  `json:"evidences"`
	ResultCode    int       `json:"result_code"`
	ResultMessage string    `json:"result_message"`
	Switches      []Device  `json:"-"`
	Products      []Product `json:"-"`
}

type Product struct {
	Name      string `json:"name"`
	MemoryMiB int    `json:"memory_mib"`
}

type Device struct {
	Arch        string `json:"arch"`
	Nonce       string `json:"nonce"`
	Evidence    string `json:"evidence"`
	Certificate string `json:"certificate"`
}

type Card struct {
	Model  string `json:"model"`
	Serial string `json:"serial"`
	Driver string `json:"driver"`
	VBIOS  string `json:"vbios"`
}

type Switch struct {
	Model   string   `json:"model"`
	Serial  string   `json:"serial"`
	BIOS    string   `json:"bios"`
	PDI     string   `json:"-"`
	GPUPDIs []string `json:"-"`
}

type Verdict struct {
	Cards      []Card
	SwitchPDIs [][]string
	Switches   []Switch
	By         string
}

type Verifier interface {
	Verify(ctx context.Context, c *Collected, nonce []byte) (*Verdict, error)
}

type Want struct {
	Policy     string
	Count      int
	Model      string
	NVSwitches int
	Any        bool
}

var chipOf = map[string]string{
	"h100": "gh100", "h200": "gh100", "h800": "gh100", "h20": "gh100",
	"b200": "gb100", "b300": "gb110",
}

func ChipOf(model string) string { return chipOf[model] }

func firstWord(s string) string {
	f := strings.Fields(strings.ToLower(s))
	if len(f) == 0 {
		return ""
	}
	m := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, f[0])
	if len(m) > 32 {
		m = m[:32]
	}
	return m
}

func Chip(hwmodel string) string { return firstWord(hwmodel) }

func ProductModel(name string) string {
	n := strings.TrimSpace(name)
	if len(n) > 7 && strings.EqualFold(n[:7], "nvidia ") {
		n = n[7:]
	}
	return firstWord(n)
}

func (c *Collected) model(chip string) (string, error) {
	if len(c.Products) != len(c.Evidences) {
		return "", fmt.Errorf("the GPU evidence names the product of %d card(s) and carries the evidence of %d: the driver's product names are required", len(c.Products), len(c.Evidences))
	}
	p := c.Products[0]
	for i, q := range c.Products {
		if q.Name != p.Name {
			return "", fmt.Errorf("the driver names card %d %.60q and card 0 %.60q: a TD's GPUs are of one model", i, q.Name, p.Name)
		}
	}
	m := ProductModel(p.Name)
	want, ok := chipOf[m]
	if !ok {
		return "", fmt.Errorf("the driver names the cards %.60q (%d MiB), which is none of the models this tool knows (h100 h200 h800 h20 b200 b300)", p.Name, p.MemoryMiB)
	}
	if want != chip {
		return "", fmt.Errorf("the driver names the cards %.60q (%d MiB), a model of the %s chip, and NVIDIA's signed evidence is of the %s chip", p.Name, p.MemoryMiB, strings.ToUpper(want), strings.ToUpper(chip))
	}
	return m, nil
}

func UEID(s string) string {
	if n, ok := new(big.Int).SetString(s, 10); ok && n.Sign() > 0 {
		return n.Text(16)
	}
	return hex.EncodeToString([]byte(s))
}

func (r *Result) IDs() []string {
	var ids []string
	for _, c := range r.Cards {
		ids = append(ids, UEID(c.Serial))
	}
	return ids
}

type Result struct {
	proto.GPU
	Cards    []Card
	Switches []Switch
	By       string
}

func (r *Result) mode() string {
	if r.CC == proto.GPUPPCIe {
		return "PPCIe on"
	}
	return "CC " + r.CC
}

func (r *Result) Summary() string {
	if r.NVSwitches > 0 {
		return fmt.Sprintf("%d x %s and %d NVSwitch(es) (%s, debug off), verified by %s", r.Count, r.Model, r.NVSwitches, r.mode(), r.By)
	}
	return fmt.Sprintf("%d x %s (%s, debug off), verified by %s", r.Count, r.Model, r.mode(), r.By)
}

func (r *Result) CardLine(i int) string {
	c := r.Cards[i]
	return fmt.Sprintf("%s, serial %s, driver %s, VBIOS %s, %s, debug off", c.Model, c.Serial, c.Driver, c.VBIOS, r.mode())
}

func (r *Result) SwitchLine(i int) string {
	s := r.Switches[i]
	return fmt.Sprintf("%s, serial %s, BIOS %s, %s, debug off", s.Model, s.Serial, s.BIOS, r.mode())
}

func checkDevices(what string, c *Collected) error {
	if c.ResultCode != 0 {
		return fmt.Errorf("the %s evidence collector reported failure %d: %.200q", what, c.ResultCode, c.ResultMessage)
	}
	if len(c.Evidences) == 0 {
		return fmt.Errorf("the %s evidence names no device", what)
	}
	for i, d := range c.Evidences {
		if d.Arch == "" || d.Arch != c.Evidences[0].Arch {
			return fmt.Errorf("the %s evidence's device %d is of architecture %.40q, device 0 of %.40q", what, i, d.Arch, c.Evidences[0].Arch)
		}
		if d.Evidence == "" {
			return fmt.Errorf("the %s evidence's device %d carries no evidence", what, i)
		}
	}
	return nil
}

func Parse(b []byte) (*Collected, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	var c Collected
	if err := d.Decode(&c); err != nil {
		return nil, fmt.Errorf("the GPU evidence is not the collector's JSON: %w", err)
	}
	if err := checkDevices("GPU", &c); err != nil {
		return nil, err
	}
	for {
		var s struct {
			Collected
			Products []Product `json:"products"`
		}
		err := d.Decode(&s)
		switch {
		case err == io.EOF:
			return &c, nil
		case err != nil:
			return nil, fmt.Errorf("the NVSwitch evidence or the product names are not the collector's JSON: %w", err)
		case s.Products != nil && len(s.Evidences) == 0 && c.Products == nil:
			c.Products = s.Products
		case s.Products == nil && c.Products == nil && c.Switches == nil:
			if err := checkDevices("NVSwitch", &s.Collected); err != nil {
				return nil, err
			}
			c.Switches = s.Evidences
		default:
			return nil, errors.New("the GPU evidence holds more than the GPUs' and the NVSwitches' evidence and the GPUs' product names")
		}
	}
}

func (c *Collected) Marshal() []byte {
	b, _ := json.Marshal(c)
	if len(c.Switches) > 0 {
		s, _ := json.Marshal(Collected{Evidences: c.Switches, ResultMessage: "Ok"})
		b = append(append(b, '\n'), s...)
	}
	if c.Products != nil {
		p, _ := json.Marshal(struct {
			Products []Product `json:"products"`
		}{c.Products})
		b = append(append(b, '\n'), p...)
	}
	return b
}

func (c *Collected) Model() string { return c.Evidences[0].Arch }

func (c *Collected) checkNonce(nonce []byte) error {
	for _, k := range []struct {
		what string
		devs []Device
	}{{"card", c.Evidences}, {"NVSwitch", c.Switches}} {
		for i, d := range k.devs {
			n, err := hex.DecodeString(d.Nonce)
			if err != nil || !bytes.Equal(n, nonce) {
				return fmt.Errorf("the GPU evidence's %s %d was collected for another nonce (%.80q)", k.what, i, d.Nonce)
			}
		}
	}
	return nil
}

func Summary(evidence []byte, checked bool) (proto.GPU, error) {
	c, err := Parse(evidence)
	if err != nil {
		return proto.GPU{}, err
	}
	g := proto.GPU{Count: len(c.Evidences), Model: c.Model(), CC: proto.GPUUnchecked, Devtools: proto.GPUUnchecked, NVSwitches: len(c.Switches)}
	if checked {
		g.CC, g.Devtools = proto.GPUOn, proto.GPUOff
		if g.NVSwitches > 0 {
			g.CC = proto.GPUPPCIe
		}
	}
	return g, nil
}

func checkTopology(vd *Verdict) error {
	if len(vd.Switches) == 0 {
		return nil
	}
	sw := map[string]bool{}
	for i, s := range vd.Switches {
		if s.PDI == "" || sw[s.PDI] {
			return fmt.Errorf("NVSwitch %d: its link ID %.40q is missing or another NVSwitch's", i, s.PDI)
		}
		sw[s.PDI] = true
		gpus := map[string]bool{}
		for _, p := range s.GPUPDIs {
			if strings.Trim(p, "0") != "" {
				gpus[p] = true
			}
		}
		if len(gpus) != len(vd.Cards) {
			return fmt.Errorf("NVSwitch %d (serial %s) is linked to %d GPU(s), and the evidence has %d", i, s.Serial, len(gpus), len(vd.Cards))
		}
	}
	if len(vd.SwitchPDIs) != len(vd.Cards) {
		return fmt.Errorf("the verdict names the NVSwitch links of %d GPU(s), and covers %d", len(vd.SwitchPDIs), len(vd.Cards))
	}
	for i, pdis := range vd.SwitchPDIs {
		seen := map[string]bool{}
		for _, p := range pdis {
			if strings.Trim(p, "0") == "" {
				continue
			}
			if !sw[p] {
				return fmt.Errorf("GPU %d (serial %s) is linked to an NVSwitch (%.40q) that is not among the attested ones", i, vd.Cards[i].Serial, p)
			}
			seen[p] = true
		}
		if len(seen) != len(sw) {
			return fmt.Errorf("GPU %d (serial %s) is linked to %d of the %d attested NVSwitches", i, vd.Cards[i].Serial, len(seen), len(sw))
		}
	}
	return nil
}

type capped struct {
	b   bytes.Buffer
	max int
}

func (w *capped) Write(p []byte) (int, error) {
	if room := w.max + 1 - w.b.Len(); room > 0 {
		w.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if n := len(t.b); n > 64<<10 {
		t.b = append([]byte(nil), t.b[n-64<<10:]...)
	}
	return len(p), nil
}

func Collect(cmd string, nonce []byte, stderr io.Writer) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), CollectTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, cmd, hex.EncodeToString(nonce))
	c.WaitDelay = 5 * time.Second
	out, errb := &capped{max: proto.MaxGPUEvidence}, &tail{}
	c.Stdout, c.Stderr = out, errb
	if stderr != nil {
		c.Stderr = io.MultiWriter(stderr, errb)
	}
	if err := c.Run(); err != nil {
		why := err.Error()
		lines := strings.Split(strings.TrimSpace(string(errb.b)), "\n")
		if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
			why = l
		}
		if ctx.Err() != nil {
			why = fmt.Sprintf("no answer within %s", CollectTimeout)
		}
		return nil, fmt.Errorf("the GPU evidence could not be collected: %s", why)
	}
	if out.b.Len() > proto.MaxGPUEvidence {
		return nil, fmt.Errorf("the GPU evidence is larger than %d bytes", proto.MaxGPUEvidence)
	}
	return out.b.Bytes(), nil
}

func Check(ctx context.Context, v Verifier, want Want, evidence []byte, gpu *proto.GPU, nonce []byte, attested bool) (*Result, error) {
	sent := len(evidence) > 0 || gpu != nil
	switch {
	case want.Count > 0 && !sent:
		return nil, fmt.Errorf("the matched launch policy %q expects %d GPU(s) of model %s, and the TD sent no GPU evidence", want.Policy, want.Count, want.Model)
	case want.Count == 0 && sent && !want.Any:
		n := 0
		if gpu != nil {
			n = gpu.Count
		}
		return nil, fmt.Errorf("the TD sent GPU evidence for %d card(s), and the matched launch policy %q expects none", n, want.Policy)
	case !sent:
		return nil, nil
	}
	if gpu == nil {
		return nil, errors.New("the TD sent GPU evidence without its summary")
	}
	if len(evidence) == 0 {
		return nil, fmt.Errorf("the TD's GPU summary names %d card(s) of model %.40q, and it sent no GPU evidence", gpu.Count, gpu.Model)
	}
	if gpu.Count != want.Count && !want.Any {
		return nil, fmt.Errorf("the matched launch policy %q expects %d GPU(s), and the TD's GPU evidence is for %d", want.Policy, want.Count, gpu.Count)
	}
	if gpu.NVSwitches != want.NVSwitches && !want.Any {
		return nil, fmt.Errorf("the matched launch policy %q expects %d NVSwitch(es), and the TD's GPU evidence is for %d", want.Policy, want.NVSwitches, gpu.NVSwitches)
	}
	cc := proto.GPUOn
	if gpu.NVSwitches > 0 {
		cc = proto.GPUPPCIe
	}
	if attested && (gpu.CC != cc || gpu.Devtools != proto.GPUOff) {
		return nil, fmt.Errorf("the TD's boot found CC %.20q and devtools %.20q; CC %s and devtools off are required", gpu.CC, gpu.Devtools, cc)
	}
	c, err := Parse(evidence)
	if err != nil {
		return nil, err
	}
	if len(c.Evidences) != gpu.Count || !strings.EqualFold(c.Model(), gpu.Model) {
		return nil, fmt.Errorf("the GPU evidence is for %d card(s) of %.40q, and its summary says %d of %.40q", len(c.Evidences), c.Model(), gpu.Count, gpu.Model)
	}
	if len(c.Switches) != gpu.NVSwitches {
		return nil, fmt.Errorf("the GPU evidence is for %d NVSwitch(es), and its summary says %d", len(c.Switches), gpu.NVSwitches)
	}
	if err := c.checkNonce(nonce); err != nil {
		return nil, err
	}
	vd, err := v.Verify(ctx, c, nonce)
	if err != nil {
		return nil, fmt.Errorf("the GPU evidence does not verify: %w", err)
	}
	if len(vd.Cards) != gpu.Count {
		return nil, fmt.Errorf("the GPU verdict covers %d card(s), and the evidence %d", len(vd.Cards), gpu.Count)
	}
	if len(vd.Switches) != gpu.NVSwitches {
		return nil, fmt.Errorf("the GPU verdict covers %d NVSwitch(es), and the evidence %d", len(vd.Switches), gpu.NVSwitches)
	}
	chip := Chip(vd.Cards[0].Model)
	serials := map[string]int{}
	for i, c := range vd.Cards {
		if m := Chip(c.Model); m == "" || m != chip {
			return nil, fmt.Errorf("NVIDIA's signed chip of GPU %d is %.40q (%s), of GPU 0 %.40q (%s): a TD's GPUs are of one model", i, c.Model, m, vd.Cards[0].Model, chip)
		}
		if j, seen := serials[c.Serial]; seen {
			return nil, fmt.Errorf("GPUs %d and %d have the same signed serial %.40q: one card counted twice", j, i, c.Serial)
		}
		serials[c.Serial] = i
	}
	model, err := c.model(chip)
	if err != nil {
		return nil, err
	}
	if !want.Any && model != strings.ToLower(want.Model) {
		return nil, fmt.Errorf("the matched launch policy %q expects GPUs of model %s, and the TD's are %s (%.60q, NVIDIA's signed chip %.40q)", want.Policy, want.Model, model, c.Products[0].Name, vd.Cards[0].Model)
	}
	if err := checkTopology(vd); err != nil {
		return nil, fmt.Errorf("the GPUs and NVSwitches are not one board: %w", err)
	}
	r := &Result{GPU: *gpu, Cards: vd.Cards, Switches: vd.Switches, By: vd.By}
	r.Model = model
	return r, nil
}
