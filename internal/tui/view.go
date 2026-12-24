package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

type seg struct {
	s  string
	st lipgloss.Style
}

func line(w int, segs ...seg) string {
	var b strings.Builder
	left := w
	for _, g := range segs {
		if left <= 0 {
			break
		}
		gw := lipgloss.Width(g.s)
		if gw > left {
			b.WriteString(g.st.Render(cut(g.s, left)))
			break
		}
		b.WriteString(g.st.Render(g.s))
		left -= gw
	}
	return b.String()
}

func pad(s string, w int) string {
	if n := w - lipgloss.Width(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

func fit(s string, w int) string { return pad(cut(s, w), w) }

var spinner = []string{"◐", "◓", "◑", "◒"}

func (m *Model) glyphOf(k kind) string {
	if k == kPending {
		return spinner[m.frame%len(spinner)]
	}
	return glyph(k)
}

func (m *Model) rule(title, right string, w int, on bool) string {
	ch, ts, rs := "─", m.st.title, m.st.border
	if on {
		ch, ts, rs = "━", m.st.titleOn, m.st.accent
	}
	head := ch + " " + title + " "
	tail := ""
	if right != "" {
		tail = " " + right + " " + ch
	}
	fill := w - lipgloss.Width(head) - lipgloss.Width(tail)
	if fill < 1 {
		right, tail = "", ""
		fill = w - lipgloss.Width(head)
	}
	if fill < 1 {
		return line(w, seg{head, ts})
	}
	segs := []seg{{ch + " ", rs}, {title, ts}, {" " + strings.Repeat(ch, fill), rs}}
	if tail != "" {
		segs = append(segs, seg{" " + right + " ", m.st.muted}, seg{ch, rs})
	}
	return line(w, segs...)
}

// --- the screen ---------------------------------------------------------------

func (m *Model) View() string {
	if m.w < 40 || m.h < 12 {
		out := wrap(fmt.Sprintf("%s needs a terminal of at least 40×12; this one is %d×%d.", m.o.Prog, m.w, m.h), max(1, m.w))
		for len(out) < m.h {
			out = append(out, "")
		}
		return strings.Join(out[:max(1, m.h)], "\n")
	}
	top := []string{m.header()}
	foot := m.footer()
	var panel []string
	if m.panelOn && len(m.results) > 0 && m.scr != scrHelp {
		ph := 7
		if m.h >= 36 {
			ph = 10
		} else if m.h < 20 {
			ph = max(3, m.h/4)
		}
		panel = m.panel(m.w, ph)
	}
	bodyH := max(0, m.h-len(top)-len(panel)-len(foot))
	var body []string
	switch {
	case m.scr == scrHelp:
		body = scroll(m.helpLines(), m.off, bodyH)
	case !m.loaded && m.loadErr != "":
		body = m.failed(m.w)
	case !m.loaded:
		body = []string{"", line(m.w, seg{"  " + m.glyphOf(kPending) + " ", m.st.pending}, seg{"loading " + m.o.Prog + " status", m.st.muted})}
	case m.wide():
		lw := m.listW()
		dw := m.w - lw - 2
		left := m.listPane(lw, bodyH)
		right := scroll(m.detailLines(dw), m.detailOff(), bodyH)
		div := m.st.border.Render("│")
		for i := 0; i < bodyH; i++ {
			l, r := "", ""
			if i < len(left) {
				l = left[i]
			}
			if i < len(right) {
				r = right[i]
			}
			body = append(body, pad(l, lw)+div+" "+r)
		}
	case m.scr == scrDetail:
		body = scroll(m.detailLines(m.w), m.off, bodyH)
	case m.stacked(bodyH):
		n := len(m.visible()) + 2
		body = append(m.listPane(m.w, n), "")
		body = append(body, m.detailLines(m.w)...)
	default:
		body = m.listPane(m.w, bodyH)
	}
	if len(body) > bodyH {
		body = body[:bodyH]
	}
	for len(body) < bodyH {
		body = append(body, "")
	}
	lines := append(top, body...)
	lines = append(lines, panel...)
	lines = append(lines, foot...)
	return strings.Join(lines, "\n")
}

func (m *Model) stacked(bodyH int) bool {
	return !m.wide() && m.scr == scrList && m.selected() != nil && bodyH-len(m.visible())-3 >= 7
}

func (m *Model) bodyH() int {
	h := m.h - 4
	if m.panelOn && len(m.results) > 0 {
		h -= 7
	}
	return h
}

func (m *Model) detailOff() int {
	if m.scr == scrDetail {
		return m.off
	}
	return 0
}

func (m *Model) listW() int { return min(max(m.w/2, 52), 84) }

func (m *Model) detailW() int {
	if m.wide() {
		return m.w - m.listW() - 2
	}
	return m.w
}

func (m *Model) header() string {
	brand := seg{" " + m.o.Prog + " ", m.st.brand}
	var right []seg
	if m.running > 0 {
		right = append(right, seg{m.glyphOf(kPending) + " " + fmt.Sprintf("%d running", m.running), m.st.pending})
	}
	if m.filter != "" && m.input != inFilter {
		right = append(right, seg{fmt.Sprintf("filter %q", m.filter), m.st.accent})
	}
	if m.loadErr != "" && m.loaded {
		right = append(right, seg{"✗ stale: the last load failed", m.st.bad})
	}
	var left [][]seg
	switch {
	case !m.loaded:
		left = [][]seg{{brand}}
	case !m.status.Configured:
		left = [][]seg{{brand, {"  not set up", m.st.warn}}}
	default:
		n := len(m.status.Sandboxes)
		count := fmt.Sprintf("%d sandboxes", n)
		if n == 1 {
			count = "1 sandbox"
		}
		long, short := []seg{brand, {"  " + m.status.Entry, m.st.muted}, {"  " + count, m.st.strong}}, []seg{brand, {"  " + count, m.st.strong}}
		words := map[kind]string{kOK: "running", kWarn: "need you", kPending: "in progress", kBad: "failed", kOff: "stopped", kUnknown: "other"}
		tally := map[kind]int{}
		for _, s := range m.status.Sandboxes {
			tally[stateKind(s)]++
		}
		var full, compact []seg
		for _, k := range []kind{kOK, kWarn, kPending, kBad, kOff, kUnknown} {
			if tally[k] == 0 {
				continue
			}
			full = append(full, seg{"  " + glyph(k) + " ", m.st.of(k)}, seg{fmt.Sprintf("%d %s", tally[k], words[k]), m.st.muted})
			compact = append(compact, seg{" " + glyph(k), m.st.of(k)}, seg{fmt.Sprint(tally[k]), m.st.muted})
		}
		left = [][]seg{append(append([]seg{}, long...), full...), append(append([]seg{}, long...), compact...), append(short, compact...), long, short}
	}
	rw := 0
	for _, g := range right {
		rw += lipgloss.Width(g.s) + 2
	}
	for _, l := range left {
		lw := 0
		for _, g := range l {
			lw += lipgloss.Width(g.s)
		}
		if lw+rw <= m.w {
			s := line(m.w-rw, l...)
			if len(right) > 0 {
				s = pad(s, m.w-rw)
				for _, g := range right {
					s += "  " + g.st.Render(g.s)
				}
			}
			return s
		}
	}
	s := line(m.w-rw, left[len(left)-1]...)
	if len(right) > 0 {
		s = pad(s, m.w-rw)
		for _, g := range right {
			s += "  " + g.st.Render(g.s)
		}
	}
	return s
}

// --- the list -----------------------------------------------------------------

// listPane is the list of sandboxes in w by h: its title, the column
// heads, a row a sandbox. Below 60 columns only the name and the state.
func (m *Model) listPane(w, h int) []string {
	on := m.scr == scrList && !m.panelFoc
	all := len(m.status.Sandboxes)
	v := m.visible()
	count := fmt.Sprint(all)
	if m.filter != "" || m.input == inFilter {
		count = fmt.Sprintf("%d of %d", len(v), all)
	}
	right := ""
	if m.filter != "" && m.input != inFilter {
		right = "/" + m.filter
	}
	out := []string{m.rule("SANDBOXES "+count, right, w, on)}
	if m.loadErr != "" && all == 0 {
		return append(out, m.failed(w)...)
	}
	if len(v) == 0 {
		if m.filter != "" {
			return append(out, "", line(w, seg{"  No sandbox matches ", m.st.text}, seg{fmt.Sprintf("%q", m.filter), m.st.accent}, seg{". Esc clears the filter.", m.st.text}))
		}
		return append(out, "",
			line(w, seg{"  No sandboxes yet.", m.st.strong}),
			"",
			line(w, seg{"  n  ", m.st.key}, seg{newAction(m.o.Prog, "NAME").Line(), m.st.text}),
			line(w, seg{"     asks the name, then runs it with the terminal: pick a machine there", m.st.muted}))
	}
	nameW, stateW, sizeW := 4, 5, 4
	for _, s := range v {
		nameW = max(nameW, lipgloss.Width(s.Name))
		stateW = max(stateW, lipgloss.Width(shownState(s)))
		sizeW = max(sizeW, lipgloss.Width(s.Size))
	}
	nameW, stateW, sizeW = min(nameW, 22), min(stateW, 18), min(sizeW, 8)
	const verW, nextW = 13, 10
	type col struct {
		head string
		w    int
	}
	cols := []col{}
	if w < 90 {
		nameW, stateW = min(nameW, 16), min(stateW, 16)
	}
	left := w - 4 - nameW - 2 - stateW
	if w >= 48 {
		for _, c := range []col{{"NEXT", nextW}, {"VERIFIED", verW}, {"SIZE", sizeW}} {
			if left >= c.w+2 {
				cols = append(cols, c)
				left -= c.w + 2
			}
		}
		if left >= 16 {
			cols = append(cols, col{"URL", left - 2})
		}
	}
	has := map[string]int{}
	for _, c := range cols {
		has[c.head] = c.w
	}
	order := []string{"NEXT", "SIZE", "VERIFIED", "URL"}
	head := "    " + fit("NAME", nameW) + "  " + fit("STATE", stateW)
	for _, o := range order {
		if cw, ok := has[o]; ok {
			head += "  " + fit(o, cw)
		}
	}
	out = append(out, m.st.muted.Render(strings.TrimRight(cut(head, w), " ")))
	rows := max(1, h-len(out))
	first := 0
	if m.sel >= rows {
		first = m.sel - rows + 1
	}
	for i := first; i < len(v) && len(out) < h; i++ {
		s := v[i]
		k := stateKind(s)
		nk, nw := nextKey(m.o.Prog, s)
		ver, verK := "—", kNone
		if s.NotConfidential {
			ver = "not confidential"
		}
		if s.VerifiedHostKey {
			ver, verK = "✓ yes", kOK
			if s.LastVerified != nil {
				ver = "✓ " + s.LastVerified.Local().Format("01-02 15:04")
			}
		}
		stateSt := m.st.of(k)
		if k == kOK {
			stateSt = m.st.text
		}
		segs := []seg{{"  " + m.glyphOf(k) + " ", m.st.of(k)}}
		nm := fit(s.Name, nameW)
		if at := strings.Index(nm, m.filter); m.filter != "" && at >= 0 {
			segs = append(segs, seg{nm[:at], m.st.text}, seg{m.filter, m.st.accentBold.Underline(true)}, seg{nm[at+len(m.filter):], m.st.text})
		} else {
			segs = append(segs, seg{nm, m.st.text})
		}
		segs = append(segs, seg{"  ", m.st.text}, seg{fit(shownState(s), stateW), stateSt})
		for _, o := range order {
			cw, ok := has[o]
			if !ok {
				continue
			}
			segs = append(segs, seg{"  ", m.st.text})
			switch o {
			case "NEXT":
				if nk != "" {
					segs = append(segs, seg{nk + " ", m.st.key}, seg{fit(nw, cw-2), m.st.accent})
				} else {
					segs = append(segs, seg{fit("", cw), m.st.text})
				}
			case "SIZE":
				segs = append(segs, seg{fit(s.Size, cw), m.st.muted})
			case "VERIFIED":
				if verK == kOK {
					segs = append(segs, seg{"✓ ", m.st.ok}, seg{fit(strings.TrimPrefix(ver, "✓ "), cw-2), m.st.muted})
				} else {
					segs = append(segs, seg{fit(ver, cw), m.st.faint})
				}
			case "URL":
				segs = append(segs, seg{fit(strings.TrimPrefix(s.URL, "https://"), cw), m.st.muted})
			}
		}
		if i == m.sel {
			var plain strings.Builder
			for _, g := range segs {
				plain.WriteString(g.s)
			}
			txt := "›" + strings.TrimPrefix(plain.String(), " ")
			st := m.st.sel
			if !on {
				st = m.st.selDim
			}
			out = append(out, st.Render(fit(txt, w)))
			continue
		}
		out = append(out, line(w, segs...))
	}
	return out
}

// shownState is the state as the list shows it, shorter where it is long.
func shownState(s Sandbox) string {
	if s.WaitingForKey {
		return "waiting for key"
	}
	return s.State
}

func (m *Model) failed(w int) []string {
	out := []string{"", line(w, seg{"  ✗ ", m.st.bad}, seg{"The list could not be loaded.", m.st.strong})}
	for _, l := range wrap(m.loadErr, max(1, w-4)) {
		out = append(out, line(w, seg{"    " + l, m.st.bad}))
	}
	return append(out, "", line(w, seg{"    R", m.st.key}, seg{" tries again now; the screen tries every " + m.o.Every.String() + " anyway.", m.st.muted}))
}

// --- the details --------------------------------------------------------------

func (m *Model) shown() (*Sandbox, []byte, string) {
	if m.scr == scrDetail {
		return m.target(), m.detail, m.detailErr
	}
	s := m.selected()
	if s == nil {
		return nil, nil, ""
	}
	return s, m.shows[s.Name], ""
}

type showData struct {
	VCPUs      int    `json:"vcpus"`
	MemoryGiB  int    `json:"memory_gib"`
	DiskGiB    int    `json:"disk_gib"`
	Image      string `json:"image"`
	BootStages *struct {
		Stages []struct {
			Name string `json:"name"`
			MS   int64  `json:"ms"`
		} `json:"stages"`
		OwnerWaitMS int64 `json:"owner_wait_ms"`
		PlatformMS  int64 `json:"platform_ms"`
	} `json:"boot_stages"`
}

// detailLines are one sandbox in w columns: its state, what this machine
// verified, the actions it can take now, its last boot and the rest of
// "show NAME --json".
func (m *Model) detailLines(w int) []string {
	t, raw, rawErr := m.shown()
	on := m.scr == scrDetail && !m.panelFoc
	if t == nil {
		return m.machineLines(w)
	}
	name := t.Name
	out := []string{m.rule(name, "", w, on)}
	k := stateKind(*t)
	st := []seg{{" " + m.glyphOf(k) + " ", m.st.of(k)}, {t.State, m.st.of(k).Bold(true)}}
	if t.State == "" {
		st = []seg{{" · ", m.st.muted}, {"not in the list", m.st.muted}}
	}
	if t.Reason != "" {
		st = append(st, seg{"  " + t.Reason, m.st.muted})
	}
	out = append(out, line(w, st...))
	var d showData
	if raw != nil {
		json.Unmarshal(raw, &d)
	}
	var spec []string
	for _, p := range []struct {
		n    int
		unit string
	}{{d.VCPUs, " vCPU"}, {d.MemoryGiB, " GiB memory"}, {d.DiskGiB, " GiB disk"}} {
		if p.n > 0 {
			spec = append(spec, fmt.Sprint(p.n)+p.unit)
		}
	}
	size := t.Size
	if size != "" || len(spec) > 0 {
		segs := []seg{{"   " + size, m.st.text}}
		if len(spec) > 0 {
			segs = append(segs, seg{"  " + strings.Join(spec, " · "), m.st.muted})
		}
		if d.Image != "" {
			segs = append(segs, seg{"  " + d.Image, m.st.muted})
		}
		out = append(out, line(w, segs...))
	}
	if t.VerifiedHostKey {
		when := ""
		if t.LastVerified != nil {
			when = "  " + t.LastVerified.Local().Format("2006-01-02 15:04")
		}
		out = append(out, line(w, seg{" ✓ ", m.st.ok}, seg{"verified here", m.st.text}, seg{when + "  host key on record", m.st.muted}))
	} else if t.NotConfidential {
		out = append(out, line(w, seg{" · ", m.st.muted}, seg{"not confidential", m.st.text}, seg{"  a GPU sandbox: its machine's provider can see its data; nothing to verify", m.st.muted}))
	} else {
		out = append(out, line(w, seg{" · ", m.st.muted}, seg{"not verified here", m.st.text}, seg{"  no host key of it yet: v checks it", m.st.muted}))
	}
	if c := m.checked[name]; c != "" {
		out = append(out, line(w, seg{"   this session: " + c, m.st.muted}))
	}
	if t.URL != "" {
		out = append(out, line(w, seg{"   " + t.URL, m.st.accent}))
	}
	out = append(out, "", line(w, seg{" ACTIONS", m.st.title}))
	for _, ka := range keyActions {
		a, ok := actionFor(m.o.Prog, ka.key, *t)
		if !ok && ka.key != "d" {
			continue
		}
		if ka.key == "d" && !on {
			out = append(out, line(w, seg{"  d  ", m.st.key}, seg{"delete", m.st.text}, seg{"  after you type " + name + "; the command shows first", m.st.muted}))
			continue
		}
		if ka.key == "d" {
			out = append(out, line(w, seg{"  d  ", m.st.key}, seg{deleteAction(m.o.Prog, name).Line(), m.st.text}, seg{"  (once you type " + name + ")", m.st.muted}))
			continue
		}
		cmd := m.withFlags(a).Line()
		if why := blocked(ka.key, *t); why != "" {
			out = append(out, line(w, seg{"  " + ka.key + "  " + cmd, m.st.disabled}, seg{"  not now: " + strings.SplitN(why, ": ", 2)[0], m.st.disabled}))
			continue
		}
		key := m.st.key
		if nk, _ := nextKey(m.o.Prog, *t); nk == ka.key {
			out = append(out, line(w, seg{"  " + ka.key + "  ", key}, seg{cmd, m.st.strong}, seg{"  ◂ next", m.st.accent}))
			continue
		}
		out = append(out, line(w, seg{"  " + ka.key + "  ", key}, seg{cmd, m.st.text}))
	}
	if d.BootStages != nil && len(d.BootStages.Stages) > 1 {
		out = append(out, "")
		out = append(out, m.bootLines(d, w)...)
	}
	out = append(out, "", line(w, seg{" show " + name + " --json", m.st.title}))
	switch {
	case rawErr != "":
		out = append(out, line(w, seg{"  ✗ " + rawErr, m.st.bad}))
	case raw == nil && m.scr == scrDetail:
		out = append(out, line(w, seg{"  " + m.glyphOf(kPending) + " loading", m.st.pending}))
	case raw == nil:
		out = append(out, line(w, seg{"  enter loads it", m.st.muted}))
	default:
		shownAbove := map[string]bool{"name": true, "state": true, "reason": true, "size": true, "vcpus": true, "memory_gib": true,
			"disk_gib": true, "image": true, "https_url": true, "boot_stages": true}
		fw := 12
		for _, kv := range fields(raw) {
			if shownAbove[kv[0]] {
				continue
			}
			out = append(out, line(w, seg{"  " + fit(kv[0], fw) + " ", m.st.muted}, seg{kv[1], m.st.text}))
		}
	}
	return out
}

func (m *Model) bootLines(d showData, w int) []string {
	b := d.BootStages
	at := map[string]int64{}
	var total int64
	for _, s := range b.Stages {
		at[s.Name] = s.MS
		total = max(total, s.MS)
	}
	if total <= 0 {
		return nil
	}
	secs := func(ms int64) string { return fmt.Sprintf("%.1fs", float64(ms)/1000) }
	out := []string{line(w, seg{" LAST BOOT", m.st.title}, seg{"  " + secs(total) + " to the last stage", m.st.muted})}
	bw := max(10, min(w-4, 56))
	cell := func(ms int64) int { return int(ms * int64(bw) / total) }
	from, to := int64(-1), int64(-1)
	if v, ok := at["key_dialed"]; ok {
		if e, ok := at["owner_answered"]; ok && e > v {
			from, to = v, e
		}
	}
	var segs []seg
	segs = append(segs, seg{"  ", m.st.text})
	if from < 0 {
		segs = append(segs, seg{strings.Repeat("█", bw), m.st.accent})
	} else {
		a, z := cell(from), max(cell(to), cell(from)+1)
		segs = append(segs, seg{strings.Repeat("█", a), m.st.accent}, seg{strings.Repeat("░", z-a), m.st.warn}, seg{strings.Repeat("█", bw-z), m.st.accent})
	}
	out = append(out, line(w, segs...))
	legend := []seg{{"  █ ", m.st.accent}, {"platform", m.st.muted}}
	if b.PlatformMS > 0 {
		legend = append(legend, seg{" " + secs(b.PlatformMS), m.st.text})
	}
	if from >= 0 {
		legend = append(legend, seg{"   ░ ", m.st.warn}, seg{"waiting for you", m.st.muted}, seg{" " + secs(to-from), m.st.text})
	}
	return append(out, line(w, legend...))
}

func (m *Model) machineLines(w int) []string {
	out := []string{m.rule("THIS MACHINE", "", w, false)}
	for _, s := range m.status.Setup {
		k := map[string]kind{"ok": kOK, "warn": kWarn, "fail": kBad}[s.Status]
		out = append(out, line(w, seg{" " + glyph(k) + " ", m.st.of(k)}, seg{fit(stepLabel(s.Name), 14), m.st.text}, seg{s.Message, m.st.muted}))
	}
	return out
}

// fields are the top-level fields of a JSON object, in the order a person
// reads them first, then the others by name; values as JSON, strings bare.
func fields(raw []byte) [][2]string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return [][2]string{{"(not JSON)", strings.TrimSpace(string(raw))}}
	}
	order := []string{"name", "id", "state", "reason", "size", "vcpus", "memory_gib", "disk_gib", "image", "created", "https_url", "public", "domains", "ssh_command", "recovered", "notice", "tags", "comment"}
	rank := map[string]int{}
	for i, k := range order {
		rank[k] = i + 1
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ri, rj := rank[keys[i]], rank[keys[j]]
		switch {
		case ri != 0 && rj != 0:
			return ri < rj
		case ri != 0 || rj != 0:
			return ri != 0
		}
		return keys[i] < keys[j]
	})
	var out [][2]string
	for _, k := range keys {
		v := obj[k]
		var s string
		if json.Unmarshal(v, &s) != nil {
			var b bytes.Buffer
			if json.Compact(&b, v) == nil {
				s = b.String()
			} else {
				s = string(v)
			}
		}
		out = append(out, [2]string{k, strings.ReplaceAll(s, "\n", " ")})
	}
	return out
}

// --- help ---------------------------------------------------------------------

func (m *Model) helpLines() []string {
	p := m.o.Prog
	w := m.w
	sb := Sandbox{Name: "NAME", State: "running"}
	stopped := Sandbox{Name: "NAME", State: "stopped"}
	cmd := func(k string) string { a, _ := actionFor(p, k, sb); return a.Line() }
	start, _ := actionFor(p, "r", stopped)
	type row struct{ k, c, note string }
	rows := []row{
		{"u", cmd("u"), "waiting for its key"},
		{"s", cmd("s"), "logs in, its host key pinned"},
		{"v", cmd("v"), "checks it from here; in RESULTS"},
		{"x", cmd("x"), "in RESULTS"},
		{"r", start.Line(), "stopped, or its start failed"},
		{"r", cmd("r"), "running"},
		{"d", deleteAction(p, "NAME").Line(), "once you type NAME"},
		{"n", newAction(p, "NAME").Line(), "asks the name; pick a machine"},
		{"enter", "details", p + " show NAME --json"},
		{"tab", "next pane", "list, details, results"},
		{"j k ↑ ↓", "move, or scroll the pane in focus", ""},
		{"/", "filter by name", "esc clears it"},
		{"c", "copy the command at the bottom", "OSC 52, over SSH too"},
		{"R", "reload now", "every " + m.o.Every.String() + " anyway"},
		{"pgup pgdn", "scroll the results", ""},
		{"? esc q", "this help, back, quit", ""},
	}
	out := []string{m.rule("KEYS", "each runs one "+p+" command, shown at the bottom first", w, true)}
	cw := 0
	for _, r := range rows {
		cw = max(cw, lipgloss.Width(r.c))
	}
	notes := w-12-cw-2 >= 16
	for _, r := range rows {
		segs := []seg{{"  " + fit(r.k, 10), m.st.key}, {fit(r.c, cw), m.st.text}}
		if !notes {
			segs[1].s = r.c
		}
		if r.note != "" && notes {
			segs = append(segs, seg{"  " + r.note, m.st.muted})
		}
		out = append(out, line(w, segs...))
	}
	out = append(out, "", m.rule("COMMANDS", "agents use these and "+p+" status --json", w, false))
	for _, c := range m.o.Commands {
		out = append(out, line(w, seg{"  " + fit(c.Name, 14), m.st.strong}, seg{c.Help, m.st.muted}))
	}
	out = append(out, "", line(w, seg{fmt.Sprintf("  Every other command is the entry point's: %s ls, %s show NAME --json.", p, p), m.st.muted}))
	return out
}

// --- the setup steps ----------------------------------------------------------

var stepLabels = map[string]string{"config": "sign in", "ssh-key": "SSH key", "entry": "entry point", "policies": "launch policy", "owner-key": "disk key"}

func stepLabel(name string) string {
	if l := stepLabels[name]; l != "" {
		return l
	}
	return name
}

// --- the results panel --------------------------------------------------------

func (m *Model) panel(w, h int) []string {
	right := ""
	if m.running > 0 {
		right = fmt.Sprintf("%d running", m.running)
	}
	out := []string{m.rule("RESULTS", right, w, m.panelFoc)}
	head := func(r result) string {
		state := "running"
		if r.done {
			state = r.end
		}
		g := m.glyphOf(r.k)
		if r.done && r.k == kOK {
			g = "✓"
		} else if r.k == kOff {
			g = "■"
		}
		return line(w, seg{" " + g + " ", m.st.of(r.k)}, seg{"$ " + r.line, m.st.strong}, seg{"  (" + state + ")", m.st.of(r.k)})
	}
	last := m.results[len(m.results)-1]
	older := m.results[:len(m.results)-1]
	if n := min(len(older), max(0, (h-3)/3)); n > 0 {
		for _, r := range older[len(older)-n:] {
			out = append(out, head(r))
		}
	}
	out = append(out, head(last))
	var body []string
	if last.out != "" {
		for _, l := range strings.Split(last.out, "\n") {
			body = append(body, wrap(l, max(1, w-3))...)
		}
	}
	room := h - len(out)
	if room > 0 && len(body) > 0 {
		m.poff = min(m.poff, max(0, len(body)-room))
		for _, l := range scroll(body, m.poff, room) {
			out = append(out, line(w, seg{"   " + l, m.st.text}))
		}
	}
	for len(out) < h {
		out = append(out, "")
	}
	return out[:h]
}

// --- the bottom ---------------------------------------------------------------

type keyItem struct {
	k, what string
	keep    bool
}

// footer is three lines: the question asked or what happened, the
// command line, the keys for what is in focus.
func (m *Model) footer() []string {
	w := m.w
	var a string
	switch {
	case m.input != inNone:
		m.ti.PromptStyle = m.st.accentBold
		if m.input == inDelete {
			m.ti.PromptStyle = m.st.bad.Bold(true)
		}
		m.ti.Width = max(1, w-lipgloss.Width(m.ti.Prompt)-2)
		a = " " + m.ti.View()
	case m.loadErr != "" && m.loaded:
		a = line(w, seg{" ✗ ", m.st.bad}, seg{m.loadErr, m.st.bad})
	case m.msg != "":
		g := map[kind]string{kOK: "✓", kBad: "✗", kWarn: "◆", kOff: "■", kPending: m.glyphOf(kPending)}[m.msgKind]
		if g == "" {
			g = "·"
		}
		st := m.st.of(m.msgKind)
		if m.msgKind == kNone {
			st = m.st.muted
		}
		a = line(w, seg{" " + g + " ", st}, seg{m.msg, st})
	}
	var b string
	dollar := func(cmd string, st lipgloss.Style) string {
		return line(w, seg{" $ ", m.st.accentBold}, seg{cmd, st})
	}
	next := func(cmd string) string {
		return line(w, seg{" next: ", m.st.muted}, seg{cmd, m.st.accent})
	}
	switch {
	case m.input == inNewName:
		name := strings.TrimSpace(m.ti.Value())
		if name == "" {
			name = "NAME"
		}
		b = dollar(newAction(m.o.Prog, name).Line(), m.st.strong)
	case m.input == inDelete:
		st := m.st.muted
		if strings.TrimSpace(m.ti.Value()) == m.delName {
			st = m.st.bad.Bold(true)
		}
		b = line(w, seg{" ✗ ", m.st.bad}, seg{"deletes " + m.delName + " for good: " + deleteAction(m.o.Prog, m.delName).Line(), st})
	case m.current != "":
		b = dollar(m.current, m.st.strong)
	case m.hint != "":
		b = next(m.hint)
	default:
		if t := m.target(); t != nil && t.Next != "" && m.loaded && m.status.Configured {
			b = next(t.Next)
		}
	}
	return []string{a, b, m.band()}
}

func (m *Model) band() string {
	mode, ms := "LIST", m.st.brand
	var items []keyItem
	switch {
	case m.input == inFilter:
		mode, items = "FILTER", []keyItem{{"enter", "keep", true}, {"esc", "clear", true}}
	case m.input == inNewName:
		mode, items = "NEW", []keyItem{{"enter", "run it: pick a machine", true}, {"esc", "cancel", true}}
	case m.input == inDelete:
		mode, ms, items = "DELETE", m.st.pillBad, []keyItem{{"enter", "delete", true}, {"esc", "keep it", true}}
	case m.scr == scrHelp:
		mode, items = "HELP", []keyItem{{"j k", "scroll", true}, {"esc", "back", true}, {"q", "quit", true}}
	case !m.loaded:
		items = []keyItem{{"R", "reload", true}, {"q", "quit", true}}
	default:
		if m.panelFoc {
			mode = "RESULTS"
			items = append(items, keyItem{"j k", "scroll", true}, keyItem{"esc", "back", true})
		} else if m.scr == scrDetail {
			mode = "DETAIL"
		}
		if t := m.target(); t != nil && !m.panelFoc {
			for _, ka := range keyActions {
				a, ok := actionFor(m.o.Prog, ka.key, *t)
				switch {
				case ka.key == "d":
					items = append(items, keyItem{"d", "delete", true})
				case ok && blocked(ka.key, *t) == "":
					items = append(items, keyItem{ka.key, a.Args[1], true})
				}
			}
		}
		if m.scr == scrList && !m.panelFoc {
			if m.selected() != nil {
				items = append(items, keyItem{"enter", "details", false})
			}
			items = append(items, keyItem{"n", "new", false}, keyItem{"/", "filter", false})
		} else if m.scr == scrDetail && !m.panelFoc {
			items = append(items, keyItem{"esc", "list", false})
		}
		if m.wide() || m.panelOn {
			items = append(items, keyItem{"tab", "pane", false})
		}
		items = append(items, keyItem{"c", "copy", false}, keyItem{"?", "help", true}, keyItem{"q", "quit", false})
	}
	pill := ms.Render(" " + mode + " ")
	pw := lipgloss.Width(pill) + 1
	render := func(items []keyItem) (string, int) {
		var b strings.Builder
		n := pw
		for i, it := range items {
			if i > 0 {
				b.WriteString("  ")
				n += 2
			}
			b.WriteString(m.st.bandKey.Render(it.k) + m.st.band.Render(" "+it.what))
			n += lipgloss.Width(it.k + " " + it.what)
		}
		return b.String(), n
	}
	s, n := render(items)
	for n > m.w {
		drop := -1
		for i := len(items) - 1; i >= 0; i-- {
			if !items[i].keep {
				drop = i
				break
			}
		}
		if drop < 0 {
			var acts []string
			var rest []keyItem
			for _, it := range items {
				if strings.Contains("usvxrd", it.k) && len(it.k) == 1 {
					acts = append(acts, it.k)
					continue
				}
				rest = append(rest, it)
			}
			if len(acts) > 1 {
				items = append([]keyItem{{strings.Join(acts, " "), "act", true}}, rest...)
				s, n = render(items)
			}
			if n > m.w {
				return line(m.w, seg{" " + mode + " ", ms}) + " " + cut(stripKeys(items), m.w-pw)
			}
			break
		}
		items = append(items[:drop], items[drop+1:]...)
		s, n = render(items)
	}
	return pill + " " + s
}

func stripKeys(items []keyItem) string {
	var p []string
	for _, it := range items {
		p = append(p, it.k+" "+it.what)
	}
	return strings.Join(p, "  ")
}

// --- text ---------------------------------------------------------------------

// cut is s in at most w columns, "…" where it was cut.
func cut(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= w {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && lipgloss.Width(string(r))+1 > w {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

// wrap breaks text into lines of at most w columns at spaces.
func wrap(s string, w int) []string {
	if s == "" {
		return []string{""}
	}
	var out []string
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" && lipgloss.Width(line)+1+lipgloss.Width(word) <= w {
			line += " " + word
			continue
		}
		if line != "" {
			out = append(out, cut(line, w))
		}
		line = word
		for r := []rune(line); w > 0 && len(r) > w; r = []rune(line) {
			out = append(out, cut(string(r[:w]), w))
			line = string(r[w:])
		}
	}
	return append(out, cut(line, w))
}

// scroll is h lines of lines from off.
func scroll(lines []string, off, h int) []string {
	if off > len(lines)-1 {
		off = max(0, len(lines)-1)
	}
	lines = lines[off:]
	if len(lines) > h {
		lines = lines[:max(0, h)]
	}
	return lines
}
