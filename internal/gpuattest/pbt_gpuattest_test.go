package gpuattest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"

	"github.com/hanlinai/trajrl-cli/internal/proto"
)

type pbtVerifier struct {
	vd    *Verdict
	err   error
	calls int
	nonce []byte
	seen  *Collected
}

func (v *pbtVerifier) Verify(_ context.Context, c *Collected, nonce []byte) (*Verdict, error) {
	v.calls++
	v.nonce, v.seen = nonce, c
	if v.err != nil {
		return nil, v.err
	}
	return v.vd, nil
}

type pbtWorld struct {
	n, k      int
	arch      string
	chip      string
	product   string
	model     string
	nonce     []byte
	col       *Collected
	gpu       *proto.GPU
	want      Want
	attested  bool
	vd        *Verdict
	verr      error
	evidence  []byte
	noSummary bool
}

func pbtNonceGen() *rapid.Generator[[]byte] {
	return rapid.SliceOfN(rapid.Byte(), 32, 32)
}

var pbtModels = []struct{ product, model, chip, signed string }{
	{"NVIDIA H100 80GB HBM3", "h100", "gh100", "GH100 A01 GSP BROM"},
	{"NVIDIA H200", "h200", "gh100", "GH100 A01 GSP BROM"},
	{"nvidia h100 pcie", "h100", "gh100", "gh100"},
	{"H800", "h800", "gh100", "GH100"},
	{"  NVIDIA H20", "h20", "gh100", "GH100 B01"},
	{"NVIDIA B200", "b200", "gb100", "GB100 A01 GSP BROM"},
	{"NVIDIA B300", "b300", "gb110", "GB110 A01"},
}

func pbtBaseWorld(rt *rapid.T) *pbtWorld {
	w := &pbtWorld{}
	w.n = rapid.IntRange(1, 4).Draw(rt, "cards")
	w.k = rapid.IntRange(0, 2).Draw(rt, "switches")
	m := rapid.SampledFrom(pbtModels).Draw(rt, "model")
	w.product, w.model, w.chip = m.product, m.model, m.chip
	w.arch = rapid.SampledFrom([]string{"HOPPER", "BLACKWELL", "hopper"}).Draw(rt, "arch")
	w.nonce = pbtNonceGen().Draw(rt, "nonce")
	n := hex.EncodeToString(w.nonce)
	if rapid.Bool().Draw(rt, "upperNonce") {
		n = strings.ToUpper(n)
	}
	w.col = &Collected{ResultMessage: "Ok"}
	w.vd = &Verdict{By: "pbt"}
	var gpuPDIs, swPDIs []string
	for i := range w.n {
		gpuPDIs = append(gpuPDIs, fmt.Sprintf("%016x", 0x5a00+i))
	}
	for i := range w.k {
		swPDIs = append(swPDIs, fmt.Sprintf("%016x", 0x5b00+i))
	}
	for i := range w.n {
		w.col.Evidences = append(w.col.Evidences, Device{Arch: w.arch, Nonce: n, Evidence: fmt.Sprintf("ZXZpZGVuY2U%d", i), Certificate: "Y2VydA"})
		w.col.Products = append(w.col.Products, Product{Name: w.product, MemoryMiB: 81559})
		w.vd.Cards = append(w.vd.Cards, Card{Model: m.signed, Serial: strconv.Itoa(1000 + i), Driver: "595.91.07", VBIOS: "96.00.00.00.00"})
		var links []string
		if w.k > 0 {
			links = append(slices.Clone(swPDIs), "0000000000000000")
		}
		w.vd.SwitchPDIs = append(w.vd.SwitchPDIs, links)
	}
	for i := range w.k {
		w.col.Switches = append(w.col.Switches, Device{Arch: "LS10", Nonce: n, Evidence: fmt.Sprintf("c3dpdGNo%d", i), Certificate: "Y2VydA"})
		w.vd.Switches = append(w.vd.Switches, Switch{Model: "LS10", Serial: strconv.Itoa(2000 + i), BIOS: "96.10.55.00.01", PDI: swPDIs[i], GPUPDIs: append(slices.Clone(gpuPDIs), "0000000000000000", "")})
	}
	cc := proto.GPUOn
	if w.k > 0 {
		cc = proto.GPUPPCIe
	}
	sm := w.arch
	if rapid.Bool().Draw(rt, "summaryModelCase") {
		sm = strings.ToLower(sm)
	}
	w.gpu = &proto.GPU{Count: w.n, Model: sm, CC: cc, Devtools: proto.GPUOff, NVSwitches: w.k}
	wm := w.model
	if rapid.Bool().Draw(rt, "wantModelCase") {
		wm = strings.ToUpper(wm)
	}
	w.want = Want{Policy: "pbt", Count: w.n, Model: wm, NVSwitches: w.k}
	w.attested = rapid.Bool().Draw(rt, "attested")
	return w
}

func (w *pbtWorld) check() (*Result, *pbtVerifier, error) {
	v := &pbtVerifier{vd: w.vd, err: w.verr}
	ev := w.evidence
	if ev == nil && w.col != nil {
		ev = w.col.Marshal()
	}
	gpu := w.gpu
	if w.noSummary {
		gpu = nil
	}
	r, err := Check(context.Background(), v, w.want, ev, gpu, w.nonce, w.attested)
	return r, v, err
}

func pbtOtherModel(model string) string {
	for _, m := range pbtModels {
		if m.model != model {
			return m.model
		}
	}
	return "x"
}

func pbtFault(rt *rapid.T, w *pbtWorld, any bool) (string, bool) {
	faults := []string{"wantCount", "wantZero", "wantModel", "wantSwitches", "noEvidence", "noSummary", "summaryCount", "summaryModel", "summarySwitches",
		"cc", "devtools", "nonce", "verifierErr", "verdictCards", "verdictSwitches", "chipEmpty", "productsCount", "productUnknown", "productOtherChip",
		"collectorFailed", "emptyEvidence", "noArch", "trailingJSON", "notJSON"}
	if w.n >= 2 {
		faults = append(faults, "chipMixed", "productsMixed", "archMixed")
	}
	if w.k > 0 {
		faults = append(faults, "switchNonce", "topoNoPDI", "topoUnknownSwitch", "topoMissingLink", "topoSwitchGPUs", "topoLinksCount", "switchEmptyEvidence")
	}
	if w.k > 1 {
		faults = append(faults, "topoDupPDI")
	}
	f := rapid.SampledFrom(faults).Draw(rt, "fault")
	d := rapid.SampledFrom([]int{-1, 1}).Draw(rt, "delta")
	other := hex.EncodeToString(append(slices.Clone(w.nonce[:31]), w.nonce[31]^1))
	effective := true
	switch f {
	case "wantCount":
		w.want.Count = rapid.SampledFrom([]int{w.n + 1, w.n - 1, w.n + 100, -w.n, math.MaxInt, math.MinInt, -1}).Draw(rt, "wantCountValue")
		effective = !any && w.want.Count != w.n
	case "wantZero":
		w.want.Count = 0
		effective = !any
	case "wantModel":
		w.want.Model = rapid.SampledFrom([]string{pbtOtherModel(w.model), "", w.model + " ", "nvidia " + w.model, w.chip, w.arch, "*"}).Draw(rt, "wantModelValue")
		effective = !any
	case "wantSwitches":
		w.want.NVSwitches = rapid.SampledFrom([]int{w.k + 1, w.k - 1, -1, math.MaxInt}).Draw(rt, "wantSwitchesValue")
		effective = !any
	case "noEvidence":
		w.evidence, w.col = []byte{}, nil
	case "noSummary":
		w.noSummary = true
	case "summaryCount":
		w.gpu.Count = rapid.SampledFrom([]int{w.n + 1, w.n - 1, 0, -1, math.MaxInt, math.MinInt}).Draw(rt, "summaryCountValue")
		w.want.Count = w.gpu.Count
	case "summaryModel":
		w.gpu.Model = rapid.SampledFrom([]string{"", w.arch + "X", w.model, "TURING"}).Draw(rt, "summaryModelValue")
	case "summarySwitches":
		w.gpu.NVSwitches = rapid.SampledFrom([]int{w.k + 1, w.k - 1, -1, math.MaxInt}).Draw(rt, "summarySwitchesValue")
		w.want.NVSwitches = w.gpu.NVSwitches
		if w.attested {
			w.gpu.CC = proto.GPUOn
			if w.gpu.NVSwitches > 0 {
				w.gpu.CC = proto.GPUPPCIe
			}
		}
	case "cc":
		w.gpu.CC = rapid.SampledFrom([]string{"", "off", proto.GPUUnchecked, "ON", proto.GPUPPCIe, proto.GPUOn}).Draw(rt, "ccValue")
		right := proto.GPUOn
		if w.k > 0 {
			right = proto.GPUPPCIe
		}
		effective = w.attested && w.gpu.CC != right
	case "devtools":
		w.gpu.Devtools = rapid.SampledFrom([]string{"", "on", proto.GPUUnchecked, "OFF"}).Draw(rt, "devtoolsValue")
		effective = w.attested
	case "nonce":
		i := rapid.IntRange(0, w.n-1).Draw(rt, "at")
		w.col.Evidences[i].Nonce = rapid.SampledFrom([]string{other, "", "zz", hex.EncodeToString(w.nonce[:31]), hex.EncodeToString(w.nonce) + "00"}).Draw(rt, "nonceValue")
	case "switchNonce":
		i := rapid.IntRange(0, w.k-1).Draw(rt, "at")
		w.col.Switches[i].Nonce = rapid.SampledFrom([]string{other, "", "zz"}).Draw(rt, "nonceValue")
	case "verifierErr":
		w.verr = errors.New("pbt: refused")
	case "verdictCards":
		if d < 0 {
			w.vd.Cards, w.vd.SwitchPDIs = w.vd.Cards[:w.n-1], w.vd.SwitchPDIs[:w.n-1]
		} else {
			w.vd.Cards, w.vd.SwitchPDIs = append(w.vd.Cards, w.vd.Cards[0]), append(w.vd.SwitchPDIs, w.vd.SwitchPDIs[0])
		}
	case "verdictSwitches":
		if d < 0 && w.k > 0 {
			w.vd.Switches = w.vd.Switches[:w.k-1]
		} else {
			w.vd.Switches = append(w.vd.Switches, Switch{Model: "LS10", Serial: "9", PDI: "00000000000099ff", GPUPDIs: w.pdis()})
			for i := range w.vd.SwitchPDIs {
				w.vd.SwitchPDIs[i] = append(w.vd.SwitchPDIs[i], "00000000000099ff")
			}
		}
	case "chipEmpty":
		i := rapid.IntRange(0, w.n-1).Draw(rt, "at")
		w.vd.Cards[i].Model = rapid.SampledFrom([]string{"", " ", "--- GH100", "!!!"}).Draw(rt, "chipValue")
	case "chipMixed":
		i := rapid.IntRange(1, w.n-1).Draw(rt, "at")
		w.vd.Cards[i].Model = "GB999 A01"
	case "productsCount":
		switch rapid.SampledFrom([]string{"nil", "fewer", "more", "empty"}).Draw(rt, "products") {
		case "nil":
			w.col.Products = nil
		case "fewer":
			w.col.Products = w.col.Products[:w.n-1]
			if len(w.col.Products) == 0 {
				w.col.Products = nil
			}
		case "more":
			w.col.Products = append(w.col.Products, w.col.Products[0])
		case "empty":
			w.col.Products = []Product{}
		}
	case "productsMixed":
		i := rapid.IntRange(1, w.n-1).Draw(rt, "at")
		w.col.Products[i].Name = w.col.Products[i].Name + " "
	case "productUnknown":
		name := rapid.SampledFrom([]string{"Tesla T4", "", "NVIDIA", "NVIDIA  ", "NVIDIA RTX 4090", "H100X", "nvidia-h100", "NVIDIA\tH100"}).Draw(rt, "productValue")
		for i := range w.col.Products {
			w.col.Products[i].Name = name
		}
		if _, known := chipOf[ProductModel(name)]; known {
			effective = false
		}
	case "productOtherChip":
		name := "NVIDIA B200"
		if w.chip == "gb100" {
			name = "NVIDIA H100"
		}
		for i := range w.col.Products {
			w.col.Products[i].Name = name
		}
	case "collectorFailed":
		w.col.ResultCode = rapid.SampledFrom([]int{1, -1, 500}).Draw(rt, "resultCode")
	case "emptyEvidence":
		w.col.Evidences[rapid.IntRange(0, w.n-1).Draw(rt, "at")].Evidence = ""
	case "switchEmptyEvidence":
		w.col.Switches[rapid.IntRange(0, w.k-1).Draw(rt, "at")].Evidence = ""
	case "noArch":
		for i := range w.col.Evidences {
			w.col.Evidences[i].Arch = ""
		}
		w.gpu.Model = ""
	case "archMixed":
		w.col.Evidences[rapid.IntRange(1, w.n-1).Draw(rt, "at")].Arch = w.arch + "2"
	case "trailingJSON":
		w.evidence = append(w.col.Marshal(), rapid.SampledFrom([]string{"\n{}", "\n{\"products\":[]}", "\n[]", "\nnull", "\n{\"evidences\":[]}", "x", "\n{\"products\":null}"}).Draw(rt, "trailing")...)
	case "notJSON":
		w.evidence = rapid.SampledFrom([][]byte{[]byte("x"), []byte("[]"), []byte("null"), []byte("{}"), []byte(`{"evidences":"x"}`), []byte(`"`), {0}, []byte(" ")}).Draw(rt, "bytes")
	case "topoNoPDI":
		w.vd.Switches[rapid.IntRange(0, w.k-1).Draw(rt, "at")].PDI = ""
	case "topoDupPDI":
		w.vd.Switches[1].PDI = w.vd.Switches[0].PDI
	case "topoUnknownSwitch":
		i := rapid.IntRange(0, w.n-1).Draw(rt, "at")
		w.vd.SwitchPDIs[i] = append(slices.Clone(w.vd.SwitchPDIs[i]), "00000000deadbeef")
	case "topoMissingLink":
		i := rapid.IntRange(0, w.n-1).Draw(rt, "at")
		w.vd.SwitchPDIs[i] = slices.Clone(w.vd.SwitchPDIs[i])[1:]
	case "topoSwitchGPUs":
		i := rapid.IntRange(0, w.k-1).Draw(rt, "at")
		if d < 0 {
			w.vd.Switches[i].GPUPDIs = w.vd.Switches[i].GPUPDIs[1:]
		} else {
			w.vd.Switches[i].GPUPDIs = append(slices.Clone(w.vd.Switches[i].GPUPDIs), "00000000000077ff")
		}
	case "topoLinksCount":
		if d < 0 {
			w.vd.SwitchPDIs = w.vd.SwitchPDIs[:w.n-1]
		} else {
			w.vd.SwitchPDIs = append(w.vd.SwitchPDIs, w.vd.SwitchPDIs[0])
		}
	}
	return f, effective
}

func (w *pbtWorld) pdis() []string {
	var out []string
	for i := range w.n {
		out = append(out, fmt.Sprintf("%016x", 0x5a00+i))
	}
	return out
}

func TestPBTCheckPassesOnlyWhenEveryCheckHolds(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtBaseWorld(rt)
		any := rapid.Bool().Draw(rt, "any")
		w.want.Any = any
		var applied []string
		broken := false
		if rapid.IntRange(0, 3).Draw(rt, "faulty") > 0 {
			f, eff := pbtFault(rt, w, any)
			applied, broken = append(applied, f), eff
		}
		r, v, err := w.check()
		if broken {
			if err == nil || r != nil {
				rt.Fatalf("with the fault %v the evidence passes: %+v", applied, r)
			}
			return
		}
		if err != nil {
			rt.Fatalf("a world where every check holds (%v, any %v) is refused: %v", applied, any, err)
		}
		if r == nil || v.calls != 1 || !bytes.Equal(v.nonce, w.nonce) {
			rt.Fatalf("passed with %d verifier call(s), result %+v", v.calls, r)
		}
		if r.Count != len(w.vd.Cards) || r.Count != w.n || r.NVSwitches != len(w.vd.Switches) || r.NVSwitches != w.k || r.Model != w.model {
			rt.Fatalf("the result says %d x %s and %d NVSwitch(es); the verified evidence is %d x %s and %d", r.Count, r.Model, r.NVSwitches, w.n, w.model, w.k)
		}
		if !any && (r.Count != w.want.Count || r.Model != strings.ToLower(w.want.Model) || r.NVSwitches != w.want.NVSwitches) {
			rt.Fatalf("the result %d x %s + %d differs from what was wanted %+v", r.Count, r.Model, r.NVSwitches, w.want)
		}
		if !reflect.DeepEqual(r.Cards, w.vd.Cards) || !reflect.DeepEqual(r.Switches, w.vd.Switches) || r.By != w.vd.By {
			rt.Fatalf("the result's cards are not the verdict's")
		}
		if chipOf[r.Model] != Chip(r.Cards[0].Model) {
			rt.Fatalf("model %s is not of the signed chip %q", r.Model, r.Cards[0].Model)
		}
		if w.attested && (r.Devtools != proto.GPUOff || (r.CC != proto.GPUOn && r.CC != proto.GPUPPCIe) || (r.CC == proto.GPUPPCIe) != (r.NVSwitches > 0)) {
			rt.Fatalf("attested, CC %q devtools %q with %d NVSwitch(es)", r.CC, r.Devtools, r.NVSwitches)
		}
		if len(r.IDs()) != r.Count {
			rt.Fatalf("%d id(s) for %d card(s)", len(r.IDs()), r.Count)
		}
		for i := range r.Cards {
			_ = r.CardLine(i)
		}
		for i := range r.Switches {
			_ = r.SwitchLine(i)
		}
		_ = r.Summary()
	})
}

func TestPBTCheckMonotoneInWant(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtBaseWorld(rt)
		if _, _, err := w.check(); err != nil {
			rt.Fatalf("the base world: %v", err)
		}
		base := w.want
		w.want = Want{Policy: "pbt",
			Count:      rapid.OneOf(rapid.Just(base.Count), rapid.IntRange(-3, 20), rapid.Int()).Draw(rt, "count"),
			Model:      rapid.OneOf(rapid.Just(base.Model), rapid.SampledFrom([]string{"h100", "H100", "h200", "h800", "h20", "b200", "b300", "", "gh100", "any", "*"}), rapid.String()).Draw(rt, "model"),
			NVSwitches: rapid.OneOf(rapid.Just(base.NVSwitches), rapid.IntRange(-2, 4), rapid.Int()).Draw(rt, "switches"),
		}
		same := w.want.Count == w.n && strings.ToLower(w.want.Model) == w.model && w.want.NVSwitches == w.k
		r, _, err := w.check()
		if (err == nil) != same {
			rt.Fatalf("the TD has %d x %s and %d NVSwitch(es); wanting %d x %q and %d: %v", w.n, w.model, w.k, w.want.Count, w.want.Model, w.want.NVSwitches, err)
		}
		if err == nil && (r.Count != w.want.Count || r.NVSwitches != w.want.NVSwitches) {
			rt.Fatalf("passed with %d cards for %d wanted", r.Count, w.want.Count)
		}
		w.want.Any = true
		r, _, err = w.check()
		if err != nil || r.Count != w.n || r.Model != w.model || r.NVSwitches != w.k {
			rt.Fatalf("Any, wanting %+v: %v %+v", w.want, err, r)
		}
		w.gpu, w.col, w.evidence = nil, nil, []byte{}
		r, v, err := w.check()
		if wantErr := w.want.Count > 0; (err != nil) != wantErr || r != nil || v.calls != 0 {
			rt.Fatalf("Any, no GPU evidence sent, wanting %d: %v %+v", w.want.Count, err, r)
		}
		w.want.Any = false
		r, v, err = w.check()
		if wantErr := w.want.Count > 0; (err != nil) != wantErr || r != nil || v.calls != 0 {
			rt.Fatalf("no GPU evidence sent, wanting %d: %v %+v", w.want.Count, err, r)
		}
	})
}

func TestPBTCheckNonceBinding(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtBaseWorld(rt)
		asked := pbtNonceGen().Draw(rt, "askedNonce")
		same := bytes.Equal(asked, w.nonce)
		w.nonce = asked
		_, v, err := w.check()
		if (err == nil) != same {
			rt.Fatalf("evidence collected for another nonce: %v", err)
		}
		if !same && v.calls != 0 {
			rt.Fatalf("evidence for another nonce was sent on to the verifier")
		}
	})
}

func TestPBTCheckOrderOfLinksDoesNotMatter(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtBaseWorld(rt)
		broken := false
		if w.k > 0 && rapid.Bool().Draw(rt, "faulty") {
			f := rapid.SampledFrom([]string{"topoUnknownSwitch", "topoMissingLink", "topoSwitchGPUs"}).Draw(rt, "fault")
			switch f {
			case "topoUnknownSwitch":
				w.vd.SwitchPDIs[0] = append(slices.Clone(w.vd.SwitchPDIs[0]), "00000000deadbeef")
			case "topoMissingLink":
				w.vd.SwitchPDIs[0] = slices.Clone(w.vd.SwitchPDIs[0])[1:]
			case "topoSwitchGPUs":
				w.vd.Switches[0].GPUPDIs = w.vd.Switches[0].GPUPDIs[1:]
			}
			broken = true
		}
		_, _, err1 := w.check()
		if (err1 != nil) != broken {
			rt.Fatalf("before any reordering: %v, want refused %v", err1, broken)
		}
		shuffle := func(label string, s []string) []string {
			return rapid.Permutation(s).Draw(rt, label)
		}
		for i := range w.vd.SwitchPDIs {
			if len(w.vd.SwitchPDIs[i]) > 0 {
				w.vd.SwitchPDIs[i] = shuffle("links", w.vd.SwitchPDIs[i])
			}
		}
		for i := range w.vd.Switches {
			w.vd.Switches[i].GPUPDIs = shuffle("gpuLinks", w.vd.Switches[i].GPUPDIs)
		}
		if w.k > 1 && rapid.Bool().Draw(rt, "swapSwitches") {
			w.vd.Switches[0], w.vd.Switches[1] = w.vd.Switches[1], w.vd.Switches[0]
		}
		_, _, err2 := w.check()
		if (err1 == nil) != (err2 == nil) {
			rt.Fatalf("reordering the links changes the verdict: %v, then %v", err1, err2)
		}
	})
}

func pbtJSONValue() *rapid.Generator[any] {
	return rapid.OneOf(
		rapid.Just[any](nil),
		rapid.Just[any](true),
		rapid.Just[any](""),
		rapid.Just[any]("x"),
		rapid.Just[any](json.Number("-1")),
		rapid.Just[any](json.Number("0")),
		rapid.Just[any](json.Number("1e400")),
		rapid.Just[any](json.Number("99999999999999999999999999")),
		rapid.Just[any](json.Number("1.5")),
		rapid.Just[any]([]any{}),
		rapid.Just[any]([]any{nil}),
		rapid.Just[any]([]any{"a", json.Number("1"), map[string]any{}}),
		rapid.Just[any](map[string]any{}),
		rapid.Just[any](map[string]any{"evidences": []any{map[string]any{"arch": "A", "evidence": "e"}}}),
		rapid.Just[any]([]any{map[string]any{"arch": "A", "evidence": "e", "nonce": []any{}}}),
		rapid.Just[any]([]any{map[string]any{"name": "NVIDIA H100", "memory_mib": json.Number("-1")}}),
		rapid.Just[any]([]any{map[string]any{"name": json.Number("7")}}),
		rapid.Just[any]("@@deep300@@"),
		rapid.Just[any]("@@deep20000@@"),
	)
}

func pbtMutateDocs(rt *rapid.T, evidence []byte) []byte {
	var docs []map[string]any
	d := json.NewDecoder(bytes.NewReader(evidence))
	d.UseNumber()
	for {
		var m map[string]any
		if err := d.Decode(&m); err != nil {
			break
		}
		docs = append(docs, m)
	}
	keys := []string{"evidences", "result_code", "result_message", "products", "Evidences", "PRODUCTS", "switches", "arch", "nonce", "evidence", "certificate", "name", "memory_mib", "extra"}
	for range rapid.IntRange(1, 3).Draw(rt, "mutations") {
		doc := docs[rapid.IntRange(0, len(docs)-1).Draw(rt, "doc")]
		target := any(doc)
		if rapid.Bool().Draw(rt, "inside") {
			for _, k := range []string{"evidences", "products"} {
				if l, ok := doc[k].([]any); ok && len(l) > 0 {
					target = l[rapid.IntRange(0, len(l)-1).Draw(rt, "element")]
				}
			}
		}
		m, ok := target.(map[string]any)
		if !ok {
			continue
		}
		k := rapid.SampledFrom(keys).Draw(rt, "key")
		if rapid.IntRange(0, 5).Draw(rt, "delete") == 0 {
			delete(m, k)
		} else {
			m[k] = pbtJSONValue().Draw(rt, "value")
		}
	}
	var out []byte
	order := rapid.Permutation(docs).Draw(rt, "order")
	if rapid.IntRange(0, 3).Draw(rt, "duplicateDoc") == 0 {
		order = append(order, order[0])
	}
	for _, m := range order {
		b, err := json.Marshal(m)
		if err != nil {
			rt.Fatal(err)
		}
		for _, n := range []int{300, 20000} {
			b = bytes.ReplaceAll(b, []byte(fmt.Sprintf(`"@@deep%d@@"`, n)), []byte(strings.Repeat("[", n)+strings.Repeat("]", n)))
		}
		out = append(append(out, b...), rapid.SampledFrom([]string{"\n", "", " ", "\r\n"}).Draw(rt, "separator")...)
	}
	return out
}

func pbtCheckParsed(rt *rapid.T, what string, c *Collected) {
	if len(c.Evidences) == 0 {
		rt.Fatalf("%s: parsed with no device", what)
	}
	for _, k := range [][]Device{c.Evidences, c.Switches} {
		for _, d := range k {
			if d.Arch == "" || d.Arch != k[0].Arch || d.Evidence == "" {
				rt.Fatalf("%s: parsed with the device %+v", what, d)
			}
		}
	}
	if c.ResultCode != 0 {
		rt.Fatalf("%s: parsed a collector's failure %d", what, c.ResultCode)
	}
	_ = c.Model()
}

func TestPBTParseAndCheckMutatedEvidence(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtBaseWorld(rt)
		orig := w.col.Marshal()
		var ev []byte
		switch rapid.SampledFrom([]string{"json", "json", "json", "bytes", "truncate", "random"}).Draw(rt, "how") {
		case "json":
			ev = pbtMutateDocs(rt, orig)
		case "bytes":
			ev = slices.Clone(orig)
			for range rapid.IntRange(1, 4).Draw(rt, "flips") {
				ev[rapid.IntRange(0, len(ev)-1).Draw(rt, "at")] = rapid.Byte().Draw(rt, "byte")
			}
		case "truncate":
			ev = orig[:rapid.IntRange(0, len(orig)).Draw(rt, "len")]
		case "random":
			ev = rapid.SliceOfN(rapid.Byte(), 0, 300).Draw(rt, "bytes")
		}
		c, err := Parse(ev)
		if err == nil {
			pbtCheckParsed(rt, "Parse", c)
			again, err := Parse(c.Marshal())
			if err != nil || !reflect.DeepEqual(pbtNorm(again), pbtNorm(c)) {
				rt.Fatalf("Parse(Marshal(c)) differs or fails (%v):\n%+v\n%+v", err, c, again)
			}
		}
		g, serr := Summary(ev, rapid.Bool().Draw(rt, "checked"))
		if (serr == nil) != (err == nil) {
			rt.Fatalf("Summary %v, Parse %v", serr, err)
		}
		if serr == nil && (g.Count != len(c.Evidences) || g.NVSwitches != len(c.Switches) || g.Model != c.Evidences[0].Arch) {
			rt.Fatalf("Summary %+v of %d card(s), %d NVSwitch(es)", g, len(c.Evidences), len(c.Switches))
		}
		w.evidence = ev
		w.want.Any = rapid.Bool().Draw(rt, "any")
		r, _, cerr := w.check()
		if cerr == nil {
			if err != nil {
				rt.Fatalf("Check passed evidence Parse refuses: %v", err)
			}
			if r.Count != len(c.Evidences) || r.Count != len(w.vd.Cards) || r.NVSwitches != len(c.Switches) || len(c.Products) != r.Count {
				rt.Fatalf("Check passed %d x %s + %d for evidence of %d card(s), %d NVSwitch(es), %d product name(s)", r.Count, r.Model, r.NVSwitches, len(c.Evidences), len(c.Switches), len(c.Products))
			}
			for _, d := range append(slices.Clone(c.Evidences), c.Switches...) {
				if !nonceIs(d.Nonce, w.nonce) {
					rt.Fatalf("Check passed evidence with the nonce %q", d.Nonce)
				}
			}
		}
	})
}

func pbtNorm(c *Collected) *Collected {
	n := *c
	if len(n.Switches) == 0 {
		n.Switches = nil
	}
	return &n
}

func TestPBTParseMarshalRoundTrip(t *testing.T) {
	str := rapid.OneOf(rapid.StringMatching(`[A-Za-z0-9+/=_-]{1,20}`), rapid.String().Filter(func(s string) bool { return s != "" && utf8.ValidString(s) }))
	dev := func(arch string) *rapid.Generator[Device] {
		return rapid.Custom(func(rt *rapid.T) Device {
			return Device{Arch: arch, Nonce: rapid.OneOf(rapid.StringMatching(`[0-9a-f]{0,64}`), rapid.String()).Draw(rt, "nonce"), Evidence: str.Draw(rt, "evidence"), Certificate: rapid.OneOf(rapid.Just(""), str).Draw(rt, "certificate")}
		})
	}
	rapid.Check(t, func(rt *rapid.T) {
		c := &Collected{ResultMessage: rapid.OneOf(rapid.Just("Ok"), rapid.String()).Draw(rt, "message")}
		c.Evidences = rapid.SliceOfN(dev(str.Draw(rt, "arch")), 1, 4).Draw(rt, "cards")
		if rapid.Bool().Draw(rt, "switches") {
			c.Switches = rapid.SliceOfN(dev(str.Draw(rt, "switchArch")), 1, 3).Draw(rt, "switchDevices")
		}
		if rapid.Bool().Draw(rt, "products") {
			c.Products = rapid.SliceOfN(rapid.Custom(func(rt *rapid.T) Product {
				return Product{Name: rapid.String().Draw(rt, "name"), MemoryMiB: rapid.Int().Draw(rt, "mib")}
			}), 0, 4).Draw(rt, "productNames")
			if c.Products == nil {
				c.Products = []Product{}
			}
		}
		b := c.Marshal()
		got, err := Parse(b)
		if err != nil {
			rt.Fatalf("Parse(Marshal(%+v)): %v\n%s", c, err, b)
		}
		if !reflect.DeepEqual(got, c) {
			rt.Fatalf("Parse(Marshal(c)) != c:\n%+v\n%+v\n%s", c, got, b)
		}
		if !bytes.Equal(got.Marshal(), b) {
			rt.Fatalf("Marshal is not stable:\n%s\n%s", b, got.Marshal())
		}
		g, err := Summary(b, true)
		wantCC := proto.GPUOn
		if len(c.Switches) > 0 {
			wantCC = proto.GPUPPCIe
		}
		if err != nil || g.Count != len(c.Evidences) || g.NVSwitches != len(c.Switches) || g.CC != wantCC || g.Devtools != proto.GPUOff {
			rt.Fatalf("Summary: %+v %v", g, err)
		}
		u, err := Summary(b, false)
		if err != nil || u.CC != proto.GPUUnchecked || u.Devtools != proto.GPUUnchecked {
			rt.Fatalf("unchecked Summary: %+v %v", u, err)
		}
	})
}

var pbtWordRe = regexp.MustCompile(`^[a-z0-9]{0,32}$`)

var pbtHexRe = regexp.MustCompile(`^[0-9a-f]*$`)

func pbtText() *rapid.Generator[string] {
	return rapid.OneOf(
		rapid.String(),
		rapid.Custom(func(rt *rapid.T) string { return string(rapid.SliceOfN(rapid.Byte(), 0, 80).Draw(rt, "bytes")) }),
		rapid.SampledFrom([]string{"", " ", "NVIDIA", "NVIDIA ", "nvidia  h100", "NVIDIA H100 80GB", "nViDiA\tH100", "NVIDIAH100", "NVIDI\xc3", "NVIDIA \xff", "GH100 A01 GSP BROM", "0", "48", "007", "-5", "+5", "1e3", "0x10", strings.Repeat("9", 400), strings.Repeat("h", 100)}),
	)
}

func TestPBTNamesAndIDs(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		s := pbtText().Draw(rt, "s")
		for what, got := range map[string]string{"Chip": Chip(s), "ProductModel": ProductModel(s), "firstWord": firstWord(s)} {
			if !pbtWordRe.MatchString(got) {
				rt.Fatalf("%s(%q) = %q", what, s, got)
			}
		}
		if Chip(s) != Chip(strings.ToUpper(s)) && utf8.ValidString(s) && strings.ToLower(strings.ToUpper(s)) == strings.ToLower(s) && len(strings.Fields(strings.ToUpper(s))) == len(strings.Fields(s)) {
			rt.Fatalf("Chip(%q) = %q and of its upper case %q", s, Chip(s), Chip(strings.ToUpper(s)))
		}
		if m := ProductModel("NVIDIA " + s); m != firstWord(s) && strings.TrimSpace(s) != "" {
			rt.Fatalf("ProductModel(%q) = %q, the first word of the rest is %q", "NVIDIA "+s, m, firstWord(s))
		}
		id := UEID(s)
		if !pbtHexRe.MatchString(id) {
			rt.Fatalf("UEID(%q) = %q", s, id)
		}
		if (id == "") != (s == "") {
			rt.Fatalf("UEID(%q) = %q", s, id)
		}
		if _, known := chipOf[ProductModel(s)]; known && ChipOf(ProductModel(s)) == "" {
			rt.Fatalf("ChipOf(%q) is empty for a known model", ProductModel(s))
		}
	})
}

func TestPBTCappedAndTail(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		limit := rapid.IntRange(0, 200).Draw(rt, "max")
		c := &capped{max: limit}
		tl := &tail{}
		var all []byte
		for range rapid.IntRange(0, 12).Draw(rt, "writes") {
			var p []byte
			if rapid.IntRange(0, 6).Draw(rt, "big") == 0 {
				p = bytes.Repeat([]byte{rapid.Byte().Draw(rt, "fill")}, rapid.IntRange(60<<10, 70<<10).Draw(rt, "bigLen"))
			} else {
				p = rapid.SliceOfN(rapid.Byte(), 0, 150).Draw(rt, "p")
			}
			for _, w := range []interface{ Write([]byte) (int, error) }{c, tl} {
				if n, err := w.Write(p); n != len(p) || err != nil {
					rt.Fatalf("Write of %d bytes: %d, %v", len(p), n, err)
				}
			}
			all = append(all, p...)
		}
		want := all[:min(len(all), limit+1)]
		if !bytes.Equal(c.b.Bytes(), want) {
			rt.Fatalf("capped at %d: holds %d bytes of %d written, want the first %d", limit, c.b.Len(), len(all), len(want))
		}
		last := all[max(0, len(all)-64<<10):]
		if !bytes.Equal(tl.b, last) {
			rt.Fatalf("tail holds %d bytes of %d written, want the last %d", len(tl.b), len(all), len(last))
		}
	})
}

func TestPBTCollect(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "collect")
	body := "#!/bin/sh\nprintf '%s' \"$1\" > \"$0.nonce\"\nif [ -s \"$0.err\" ]; then cat \"$0.err\" >&2; fi\nhead -c \"$(cat \"$0.size\")\" /dev/zero | tr '\\0' 'x'\nexit \"$(cat \"$0.code\")\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	rapid.Check(t, func(rt *rapid.T) {
		size := rapid.OneOf(rapid.IntRange(0, 2000), rapid.IntRange(proto.MaxGPUEvidence-2, proto.MaxGPUEvidence+2), rapid.Just(3*proto.MaxGPUEvidence)).Draw(rt, "size")
		code := rapid.SampledFrom([]int{0, 0, 0, 1, 3}).Draw(rt, "exit")
		errText := rapid.SampledFrom([]string{"", "nvidia-smi: not found\n", "first\nthe last line \n\n", "\n"}).Draw(rt, "stderr")
		nonce := rapid.SliceOfN(rapid.Byte(), 0, 40).Draw(rt, "nonce")
		os.WriteFile(script+".size", []byte(strconv.Itoa(size)), 0o644)
		os.WriteFile(script+".code", []byte(strconv.Itoa(code)), 0o644)
		os.WriteFile(script+".err", []byte(errText), 0o644)
		var stderr bytes.Buffer
		out, err := Collect(script, nonce, &stderr)
		got, _ := os.ReadFile(script + ".nonce")
		if string(got) != hex.EncodeToString(nonce) {
			rt.Fatalf("the collector was given %q, the nonce is %x", got, nonce)
		}
		if stderr.String() != errText {
			rt.Fatalf("stderr %q, the collector wrote %q", stderr.String(), errText)
		}
		ok := code == 0 && size <= proto.MaxGPUEvidence
		if (err == nil) != ok {
			rt.Fatalf("a collector that wrote %d bytes and exited %d: %v", size, code, err)
		}
		if err != nil {
			if out != nil {
				rt.Fatalf("a failed collection returned %d bytes", len(out))
			}
			if code != 0 {
				if last := strings.TrimSpace(errText); last != "" && !strings.Contains(err.Error(), strings.TrimSpace(last[strings.LastIndex(last, "\n")+1:])) {
					rt.Fatalf("the error %q does not carry the collector's last line of %q", err, errText)
				}
			}
			return
		}
		if len(out) != size || strings.Trim(string(out), "x") != "" {
			rt.Fatalf("collected %d bytes, the collector wrote %d", len(out), size)
		}
	})
}

func TestPBTCollectMissingCommand(t *testing.T) {
	if _, err := Collect(filepath.Join(t.TempDir(), "none"), []byte{1}, nil); err == nil {
		t.Fatal("a collector that does not exist: no error")
	}
}

func TestPBTCheckCountsDistinctCards(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		w := pbtBaseWorld(rt)
		if w.n < 2 || w.k > 0 {
			rt.Skip("needs two cards and no NVSwitch")
		}
		i := rapid.IntRange(1, w.n-1).Draw(rt, "copy")
		w.col.Evidences[i] = w.col.Evidences[0]
		w.vd.Cards[i] = w.vd.Cards[0]
		r, _, err := w.check()
		if err == nil {
			rt.Fatalf("the evidence of card 0 (serial %s) is listed again as card %d, and the result is %d x %s with the ids %v", w.vd.Cards[0].Serial, i, r.Count, r.Model, r.IDs())
		}
	})
}

func TestPBTCheckCountsDistinctCardsRepro(t *testing.T) {
	nonce := bytes.Repeat([]byte{7}, 32)
	d := Device{Arch: "HOPPER", Nonce: hex.EncodeToString(nonce), Evidence: "ZXZpZGVuY2U", Certificate: "Y2VydA"}
	c := &Collected{ResultMessage: "Ok", Evidences: []Device{d, d}, Products: []Product{{Name: "NVIDIA H100", MemoryMiB: 81559}, {Name: "NVIDIA H100", MemoryMiB: 81559}}}
	card := Card{Model: "GH100 A01 GSP BROM", Serial: "478176379286082186"}
	v := &pbtVerifier{vd: &Verdict{By: "pbt", Cards: []Card{card, card}, SwitchPDIs: [][]string{nil, nil}}}
	gpu := &proto.GPU{Count: 2, Model: "HOPPER", CC: proto.GPUOn, Devtools: proto.GPUOff}
	r, err := Check(context.Background(), v, Want{Policy: "pbt", Count: 2, Model: "h100"}, c.Marshal(), gpu, nonce, true)
	if err == nil {
		t.Fatalf("one card's evidence listed twice passes as %d x %s, ids %v", r.Count, r.Model, r.IDs())
	}
}
