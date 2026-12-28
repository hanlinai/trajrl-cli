package tui

import (
	"fmt"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Choice is one row of the machine picker: a cell for each column of its
// header, and what is shown after the label once it is picked. A row that is not Free is
// shown dimmed and cannot be chosen.
type Choice struct {
	Cells  []string
	Picked string
	Free   bool
}

// Pick asks, on the terminal, for one of rows with ↑↓ and enter. It
// returns the row's index, or -1 when it was cancelled (esc, ctrl-c).
func Pick(label, title string, header []string, rows []Choice) (int, error) {
	r := lipgloss.NewRenderer(os.Stderr)
	// The background was asked of the terminal once already (Bubble Tea
	// asks at its start): not again.
	r.SetHasDarkBackground(lipgloss.HasDarkBackground())
	m := newPick(title, header, rows, r)
	m.label = label
	fm, err := tea.NewProgram(m, tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return -1, err
	}
	return fm.(*pick).chosen, nil
}

type pick struct {
	label, title     string
	header           []string
	rows             []Choice
	cur, chosen, top int
	w, h             int
	done             bool
	t                theme
}

func newPick(title string, header []string, rows []Choice, r *lipgloss.Renderer) *pick {
	m := &pick{label: "Machine", title: title, header: header, rows: rows, cur: -1, chosen: -1, t: newTheme(r)}
	m.move(1)
	return m
}

// move puts the cursor on the next free row in direction d, if any.
func (m *pick) move(d int) {
	for i := m.cur + d; i >= 0 && i < len(m.rows); i += d {
		if m.rows[i].Free {
			m.cur = i
			break
		}
	}
	n := m.shown()
	if m.cur >= 0 {
		m.top = max(min(m.top, m.cur), m.cur-n+1)
	}
	m.top = max(0, min(m.top, len(m.rows)-n))
}

func (m *pick) shown() int {
	if m.h > 0 {
		return min(len(m.rows), max(m.h-7, 3))
	}
	return len(m.rows)
}

func (m *pick) Init() tea.Cmd { return nil }

func (m *pick) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if s, ok := msg.(tea.WindowSizeMsg); ok {
		m.w, m.h = s.Width, s.Height
		m.move(0)
		return m, nil
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch k.String() {
	case "up", "k":
		m.move(-1)
	case "down", "j":
		m.move(1)
	case "enter":
		if m.cur < 0 {
			return m, nil
		}
		m.chosen, m.done = m.cur, true
		return m, tea.Quit
	case "esc", "ctrl+c", "q":
		m.done = true
		return m, tea.Quit
	}
	return m, nil
}

func (m *pick) View() string {
	t := m.t
	if m.done {
		if m.chosen < 0 {
			return ""
		}
		return t.strong.Render(m.label+":") + " " + m.rows[m.chosen].Picked + "\n"
	}
	widths := make([]int, len(m.header))
	for i, h := range m.header {
		widths[i] = lipgloss.Width(h)
	}
	for _, r := range m.rows {
		for i, c := range r.Cells {
			widths[i] = max(widths[i], lipgloss.Width(c))
		}
	}
	row := func(cells []string) string {
		parts := make([]string, len(cells))
		for i, c := range cells {
			parts[i] = pad(c, widths[i])
		}
		s := strings.TrimRight(strings.Join(parts, "  "), " ")
		if m.w > 2 {
			s = cut(s, m.w-2)
		}
		return s
	}
	n := m.shown()
	var b strings.Builder
	b.WriteString("\n" + t.strong.Render(m.title) + "\n\n")
	b.WriteString("  " + t.muted.Render(row(m.header)) + "\n")
	for i := m.top; i < m.top+n; i++ {
		r := m.rows[i]
		st, mark := t.text, "  "
		switch {
		case !r.Free:
			st = t.disabled
		case i == m.cur:
			st, mark = t.accentBold, t.accentBold.Render("❯ ")
		}
		b.WriteString(mark + st.Render(row(r.Cells)) + "\n")
	}
	if n < len(m.rows) {
		b.WriteString("  " + t.muted.Render(fmt.Sprintf("%d–%d of %d", m.top+1, m.top+n, len(m.rows))) + "\n")
	}
	key := t.key.Render
	b.WriteString("\n" + key("↑↓") + t.muted.Render(" select · ") + key("enter") + t.muted.Render(" continue · ") + key("ctrl-c") + t.muted.Render(" cancel") + "\n")
	return b.String()
}
