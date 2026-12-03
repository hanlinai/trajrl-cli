package tui

import (
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// GPUChoice is one row of the GPU machine picker: its title, its shape,
// and what is on offer (free machines, price). A row that is not Free is
// shown dimmed and cannot be chosen.
type GPUChoice struct {
	Title, Shape, Offer, Price string
	Free                       bool
}

// PickGPU asks, on the terminal, for one of rows with ↑↓ and enter. It
// returns the row's index, or -1 when it was cancelled (esc, ctrl-c).
func PickGPU(rows []GPUChoice) (int, error) {
	r := lipgloss.NewRenderer(os.Stderr)
	// The background was asked of the terminal once already (Bubble Tea
	// asks at its start): not again.
	r.SetHasDarkBackground(lipgloss.HasDarkBackground())
	m := newGPUPick(rows, r)
	fm, err := tea.NewProgram(m, tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return -1, err
	}
	return fm.(*gpuPick).chosen, nil
}

type gpuPick struct {
	rows        []GPUChoice
	cur, chosen int
	done        bool
	t           theme
}

func newGPUPick(rows []GPUChoice, r *lipgloss.Renderer) *gpuPick {
	m := &gpuPick{rows: rows, cur: -1, chosen: -1, t: newTheme(r)}
	m.move(1)
	return m
}

// move puts the cursor on the next free row in direction d, if any.
func (m *gpuPick) move(d int) {
	for i := m.cur + d; i >= 0 && i < len(m.rows); i += d {
		if m.rows[i].Free {
			m.cur = i
			return
		}
	}
}

func (m *gpuPick) Init() tea.Cmd { return nil }

func (m *gpuPick) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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

func (m *gpuPick) View() string {
	t := m.t
	if m.done {
		if m.chosen < 0 {
			return ""
		}
		r := m.rows[m.chosen]
		if r.Price != "" {
			return t.strong.Render("GPU machine:") + " " + r.Title + " · " + r.Price + "\n"
		}
		return t.strong.Render("GPU machine:") + " " + r.Title + "\n"
	}
	var b strings.Builder
	b.WriteString("\n" + t.strong.Render("Select a dedicated GPU machine") + "\n\n")
	for i, r := range m.rows {
		title, sub := t.text, t.muted
		mark := "  "
		switch {
		case !r.Free:
			title, sub = t.disabled, t.disabled
		case i == m.cur:
			title, mark = t.accentBold, t.accentBold.Render("❯ ")
		}
		b.WriteString(mark + title.Render(r.Title) + "\n")
		b.WriteString("  " + sub.Render(r.Shape) + "\n")
		b.WriteString("  " + sub.Render(r.Offer) + "\n\n")
	}
	key := t.key.Render
	b.WriteString(key("↑↓") + t.muted.Render(" select · ") + key("enter") + t.muted.Render(" continue · ") + key("ctrl-c") + t.muted.Render(" cancel") + "\n")
	return b.String()
}
