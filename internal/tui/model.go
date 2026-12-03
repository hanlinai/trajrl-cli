package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Options are what the screen is given: where its data comes from and how
// it runs a command. cmd/trajrl fills them in; the tests give fixed ones.
type Options struct {
	// Prog is the program's name, the first word of every command line.
	Prog string
	// Commands is the command table, for the help screen.
	Commands []Command
	// Load is "trajrl status": the data of the list.
	Load func() (Status, error)
	// Show is the entry point's "show NAME --json", for the details.
	Show func(name string) ([]byte, error)
	// Runner runs an action's command.
	Runner Runner
	// Copy puts a command line on the clipboard.
	Copy func(line string) error
	// Flags are added after the command word of the commands the screen
	// runs and shows, by command ("unlock": its flags). cmd/trajrl gives
	// none, except in a rehearsal build started for the rehearsal.
	Flags map[string][]string
	// Every is how often the list is refreshed (default 10s).
	Every time.Duration
	// Renderer styles the screen (default: lipgloss's, which follows the
	// terminal and NO_COLOR).
	Renderer *lipgloss.Renderer
}

// Runner runs an action's command. The command it returns ends with a
// DoneMsg.
type Runner interface {
	Run(a Action) tea.Cmd
}

// DoneMsg is the end of an action's command: its output (Background
// only), its exit status, or Err if it could not be run at all.
type DoneMsg struct {
	Action Action
	Output string
	Code   int
	Err    error
}

type statusMsg struct {
	st  Status
	err error
}

type showMsg struct {
	name string
	raw  []byte
	err  error
}

type tickMsg struct{}

type spinMsg struct{}

type followMsg struct{ name string }

type screen int

const (
	scrList screen = iota
	scrDetail
	scrHelp
)

type inputKind int

const (
	inNone inputKind = iota
	inFilter
	inNewName
	inNewSize
	inDelete
)

type result struct {
	line string
	done bool
	end  string
	k    kind
	out  string
}

// Model is the screen's state. Its Update and View are Bubble Tea's.
type Model struct {
	o  Options
	st theme

	w, h int

	status  Status
	loaded  bool
	loadErr string
	sel     int
	selName string
	filter  string

	scr        screen
	detailName string
	detail     []byte
	detailErr  string
	off        int // scroll of the details and help
	shows      map[string][]byte

	input   inputKind
	ti      textinput.Model
	newName string
	delName string

	current string // the command line at the bottom
	hint    string
	msg     string // one line: what happened
	msgKind kind

	results  []result
	panelOn  bool
	panelFoc bool
	poff     int
	running  int
	// checked is the last line of this session's "verify NAME", by name.
	checked map[string]string

	frame    int
	spinning bool
	quitting bool
}

// New is the screen with nothing loaded yet; Init loads it.
func New(o Options) *Model {
	if o.Every == 0 {
		o.Every = 10 * time.Second
	}
	r := o.Renderer
	if r == nil {
		r = lipgloss.DefaultRenderer()
	}
	m := &Model{o: o, w: 80, h: 24, checked: map[string]string{}, shows: map[string][]byte{}}
	m.st = newTheme(r)
	m.ti = textinput.New()
	m.ti.PromptStyle = m.st.accentBold
	m.ti.Cursor.Style = m.st.accent
	m.ti.PlaceholderStyle = m.st.muted
	return m
}

func (m *Model) Init() tea.Cmd { return tea.Batch(m.load(), m.tick(), m.spin()) }

func (m *Model) load() tea.Cmd {
	return func() tea.Msg {
		st, err := m.o.Load()
		return statusMsg{st, err}
	}
}

func (m *Model) tick() tea.Cmd {
	return tea.Tick(m.o.Every, func(time.Time) tea.Msg { return tickMsg{} })
}

func (m *Model) spin() tea.Cmd {
	if m.spinning || !m.busy() {
		return nil
	}
	m.spinning = true
	return tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return spinMsg{} })
}

func (m *Model) busy() bool {
	if !m.loaded || m.running > 0 {
		return true
	}
	for _, s := range m.status.Sandboxes {
		if stateKind(s) == kPending {
			return true
		}
	}
	return false
}

func (m *Model) show(name string) tea.Cmd {
	return func() tea.Msg {
		raw, err := m.o.Show(name)
		return showMsg{name, raw, err}
	}
}

func (m *Model) follow() tea.Cmd {
	s := m.selected()
	if !(m.wide() || m.stacked(m.bodyH())) || m.scr != scrList || s == nil || m.shows[s.Name] != nil {
		return nil
	}
	name := s.Name
	return tea.Tick(300*time.Millisecond, func(time.Time) tea.Msg { return followMsg{name} })
}

// visible are the sandboxes the filter lets through.
func (m *Model) visible() []Sandbox {
	if m.filter == "" {
		return m.status.Sandboxes
	}
	var v []Sandbox
	for _, s := range m.status.Sandboxes {
		if strings.Contains(s.Name, m.filter) {
			v = append(v, s)
		}
	}
	return v
}

func (m *Model) selected() *Sandbox {
	v := m.visible()
	if m.sel < 0 || m.sel >= len(v) {
		return nil
	}
	return &v[m.sel]
}

// target is the sandbox an action key acts on: the one in the details, or
// the one selected in the list.
func (m *Model) target() *Sandbox {
	switch m.scr {
	case scrDetail:
		for _, s := range m.status.Sandboxes {
			if s.Name == m.detailName {
				return &s
			}
		}
		return &Sandbox{Name: m.detailName}
	case scrList:
		return m.selected()
	}
	return nil
}

func (m *Model) setSel(i int) {
	v := m.visible()
	if i >= len(v) {
		i = len(v) - 1
	}
	if i < 0 {
		i = 0
	}
	m.sel = i
	m.selName = ""
	if i < len(v) {
		m.selName = v[i].Name
	}
	m.current, m.hint = "", ""
}

func (m *Model) say(err bool, format string, a ...any) {
	k := kNone
	if err {
		k = kBad
	}
	m.sayK(k, format, a...)
}

func (m *Model) sayK(k kind, format string, a ...any) {
	m.msg, m.msgKind = fmt.Sprintf(format, a...), k
}

func (m *Model) wide() bool { return m.w >= 100 && m.h >= 16 }

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, m.follow()
	case statusMsg:
		if msg.err != nil {
			m.loadErr = msg.err.Error()
			return m, nil
		}
		m.loaded, m.loadErr = true, ""
		m.status = msg.st
		sel := 0
		for i, s := range m.visible() {
			if s.Name == m.selName {
				sel = i
			}
		}
		cur, hint := m.current, m.hint
		m.setSel(sel)
		m.current, m.hint = cur, hint
		return m, tea.Batch(m.spin(), m.follow())
	case tickMsg:
		return m, tea.Batch(m.load(), m.tick())
	case spinMsg:
		m.spinning = false
		m.frame++
		return m, m.spin()
	case followMsg:
		if s := m.selected(); s != nil && s.Name == msg.name && m.shows[msg.name] == nil && m.scr == scrList {
			return m, m.show(msg.name)
		}
		return m, nil
	case showMsg:
		if msg.err == nil {
			m.shows[msg.name] = msg.raw
		}
		if msg.name == m.detailName {
			m.detail, m.detailErr = msg.raw, ""
			if msg.err != nil {
				m.detailErr = msg.err.Error()
			}
		}
		return m, nil
	case DoneMsg:
		return m, m.done(msg)
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m, m.quit()
		}
		if m.input != inNone {
			return m, m.key(msg)
		}
		return m, m.press(msg.String())
	}
	if m.input != inNone {
		var c tea.Cmd
		m.ti, c = m.ti.Update(msg)
		return m, c
	}
	return m, nil
}

func (m *Model) quit() tea.Cmd {
	if m.running > 0 && !m.quitting {
		m.quitting = true
		m.sayK(kWarn, "%d command still running: q or ctrl+c again quits anyway", m.running)
		return nil
	}
	return tea.Quit
}

func ending(d DoneMsg) (string, kind) {
	switch {
	case d.Err != nil:
		return d.Err.Error(), kBad
	case d.Code == -1 || d.Code == 130:
		return "interrupted", kOff
	case d.Code != 0:
		return fmt.Sprintf("exit status %d", d.Code), kBad
	}
	return "exit status 0", kOK
}

// done is an action's command ended: say so, and load the list again.
func (m *Model) done(d DoneMsg) tea.Cmd {
	line := d.Action.Line()
	end, k := ending(d)
	if d.Action.Mode == Background {
		m.running--
		out := strings.TrimRight(d.Output, "\n")
		for i := len(m.results) - 1; i >= 0; i-- {
			if r := &m.results[i]; r.line == line && !r.done {
				r.done, r.end, r.k, r.out = true, end, k, out
				break
			}
		}
		m.poff = 0
		if len(d.Action.Args) == 3 && d.Action.Args[1] == "verify" {
			last := ""
			for _, l := range strings.Split(out, "\n") {
				if strings.TrimSpace(l) != "" {
					last = strings.TrimSpace(l)
				}
			}
			m.checked[d.Action.Args[2]] = fmt.Sprintf("%s (%s)", last, end)
		}
	}
	if m.running == 0 {
		m.quitting = false
	}
	if d.Action.Mode == Terminal || !m.panelOn {
		m.sayK(k, "%s: %s", line, end)
	}
	m.shows = map[string][]byte{}
	cmds := []tea.Cmd{m.load(), m.follow()}
	if m.scr == scrDetail {
		cmds = append(cmds, m.show(m.detailName))
	}
	return tea.Batch(cmds...)
}

// withFlags is a with Options.Flags for its command after the command word.
func (m *Model) withFlags(a Action) Action {
	if len(a.Args) < 2 || len(m.o.Flags[a.Args[1]]) == 0 {
		return a
	}
	args := append([]string{a.Args[0], a.Args[1]}, m.o.Flags[a.Args[1]]...)
	a.Args = append(args, a.Args[2:]...)
	return a
}

// run shows a's command line, then runs it.
func (m *Model) run(a Action) tea.Cmd {
	a = m.withFlags(a)
	m.current = a.Line()
	m.msg = ""
	if a.Mode == Background {
		m.running++
		m.panelOn = true
		m.poff = 0
		m.results = append(m.results, result{line: m.current, k: kPending})
		if len(m.results) > 20 {
			m.results = m.results[len(m.results)-20:]
		}
	}
	return tea.Batch(m.o.Runner.Run(a), m.spin())
}

func (m *Model) ask(k inputKind, prompt, value string) tea.Cmd {
	m.input = k
	m.ti.Reset()
	m.ti.Prompt = prompt
	m.ti.SetValue(value)
	return m.ti.Focus()
}

// key is a key while a question is asked.
func (m *Model) key(k tea.KeyMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		if m.input == inFilter {
			m.filter = ""
			m.setSel(0)
		}
		if m.input == inDelete {
			m.sayK(kOff, "not deleted")
		}
		if m.input == inNewName || m.input == inNewSize {
			m.sayK(kOff, "no new sandbox")
		}
		m.input = inNone
		m.ti.Blur()
		return m.follow()
	case "enter":
		v := strings.TrimSpace(m.ti.Value())
		kind := m.input
		m.input = inNone
		m.ti.Blur()
		switch kind {
		case inFilter:
			m.filter = v
			m.setSel(0)
			return m.follow()
		case inNewName:
			if v == "" {
				m.sayK(kOff, "no new sandbox")
				return nil
			}
			m.newName = v
			return m.ask(inNewSize, "size › ", "")
		case inNewSize:
			return m.run(newAction(m.o.Prog, m.newName, v))
		case inDelete:
			if v == "" || v != m.delName {
				m.say(true, "not deleted: type %s exactly to delete it", m.delName)
				return nil
			}
			return m.run(deleteAction(m.o.Prog, m.delName))
		}
		return nil
	}
	var c tea.Cmd
	m.ti, c = m.ti.Update(k)
	if m.input == inFilter {
		m.filter = strings.TrimSpace(m.ti.Value())
		m.setSel(0)
	}
	return c
}

func (m *Model) open() tea.Cmd {
	s := m.selected()
	if s == nil {
		return nil
	}
	m.scr, m.off, m.panelFoc = scrDetail, 0, false
	m.detailName, m.detail, m.detailErr = s.Name, m.shows[s.Name], ""
	return m.show(s.Name)
}

// press is a key on the list, the details or the help.
func (m *Model) press(k string) tea.Cmd {
	if k != "q" {
		m.quitting = false
	}
	switch k {
	case "q":
		return m.quit()
	case "?":
		m.scr, m.off, m.panelFoc = scrHelp, 0, false
		return nil
	case "esc", "backspace":
		switch {
		case m.panelFoc:
			m.panelFoc = false
		case m.scr != scrList:
			m.scr, m.off = scrList, 0
			return m.follow()
		case m.panelOn:
			m.panelOn = false
		case m.filter != "":
			m.filter = ""
			m.setSel(0)
			return m.follow()
		}
		return nil
	case "tab", "shift+tab":
		return m.cycle(k == "shift+tab")
	case "up", "k":
		switch {
		case m.panelFoc:
			m.poff = max(0, m.poff-1)
		case m.scr == scrList:
			m.setSel(m.sel - 1)
			return m.follow()
		case m.off > 0:
			m.off--
		}
		return nil
	case "down", "j":
		switch {
		case m.panelFoc:
			m.poff++
		case m.scr == scrList:
			m.setSel(m.sel + 1)
			return m.follow()
		case m.scr == scrHelp:
			m.off = min(m.off+1, max(0, len(m.helpLines())-1))
		case m.scr == scrDetail:
			m.off = min(m.off+1, max(0, len(m.detailLines(m.detailW()))-1))
		}
		return nil
	case "pgup":
		m.poff = max(0, m.poff-3)
		return nil
	case "pgdown":
		m.poff += 3
		return nil
	case "R":
		m.sayK(kPending, "refreshing")
		return m.load()
	case "c":
		line := m.current
		if line == "" {
			line = m.hint
		}
		if t := m.target(); line == "" && t != nil {
			line = t.Next
		}
		if line == "" {
			m.say(true, "no command to copy")
			return nil
		}
		if err := m.o.Copy(line); err != nil {
			m.say(true, "not copied: %v", err)
			return nil
		}
		m.sayK(kOK, "copied: %s", line)
		return nil
	}
	if m.scr == scrHelp || !m.loaded || !m.status.Configured {
		return nil
	}
	switch k {
	case "enter":
		if m.scr == scrList {
			return m.open()
		}
		return nil
	case "/":
		if m.scr == scrList {
			return m.ask(inFilter, "/", m.filter)
		}
		return nil
	case "n":
		if s := m.status.Blocking(); s != nil {
			m.current, m.hint = "", s.Next
			m.say(true, "%s", s.Message)
			return nil
		}
		return m.ask(inNewName, "name › ", "")
	case "d":
		if t := m.target(); t != nil {
			m.delName = t.Name
			m.current = ""
			return m.ask(inDelete, fmt.Sprintf("type %s to delete it for good › ", t.Name), "")
		}
		return nil
	}
	if t := m.target(); t != nil {
		if a, ok := actionFor(m.o.Prog, k, *t); ok {
			if why := blocked(k, *t); why != "" {
				m.current, m.hint = "", ""
				m.sayK(kWarn, "not run: %s", why)
				return nil
			}
			return m.run(a)
		}
	}
	return nil
}

func (m *Model) cycle(back bool) tea.Cmd {
	if m.scr == scrHelp || !m.loaded {
		return nil
	}
	panes := []string{"list", "detail"}
	if m.panelOn {
		panes = append(panes, "results")
	}
	at := 0
	switch {
	case m.panelFoc:
		at = 2
	case m.scr == scrDetail:
		at = 1
	}
	if back {
		at = (at + len(panes) - 1) % len(panes)
	} else {
		at = (at + 1) % len(panes)
	}
	switch panes[at] {
	case "list":
		m.panelFoc = false
		m.scr, m.off = scrList, 0
		return m.follow()
	case "detail":
		m.panelFoc = false
		if m.scr != scrDetail {
			return m.open()
		}
	case "results":
		m.panelFoc = true
	}
	return nil
}
