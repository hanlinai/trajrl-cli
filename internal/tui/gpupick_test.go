package tui

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

var gpuRows = []GPUChoice{
	{Title: "8 × NVIDIA H100", Shape: "640 GB VRAM · 224 vCPU · 2048 GiB · Dedicated machine", Offer: "3 available · $19.60 / hour", Free: true},
	{Title: "8 × NVIDIA H200", Shape: "1,128 GB VRAM · 224 vCPU · 2048 GiB · Dedicated machine", Offer: "None free now"},
	{Title: "2 × NVIDIA H100", Shape: "160 GB VRAM · 30 vCPU · 120 GiB · Dedicated machine", Offer: "1 available · $72.00 / hour", Price: "$72.00 / hour", Free: true},
}

func newPick() *gpuPick {
	r := lipgloss.NewRenderer(io.Discard)
	r.SetColorProfile(termenv.Ascii)
	return newGPUPick(gpuRows, r)
}

func press(m *gpuPick, k tea.KeyType) tea.Cmd {
	_, cmd := m.Update(tea.KeyMsg{Type: k})
	return cmd
}

// The picker is drawn inline, not on the whole screen: its golden file
// has no fixed height.
func TestGPUPickView(t *testing.T) {
	got := newPick().View()
	path := filepath.Join("testdata", "gpupick.golden")
	if *update {
		os.WriteFile(path, []byte(got), 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil || got != string(want) || strings.Contains(got, "\x1b") {
		t.Fatalf("the picker differs from %s (%v):\n%s", path, err, got)
	}
}

// ↓ skips a row with no machine free, enter takes the row, esc and ctrl-c
// cancel.
func TestGPUPickKeys(t *testing.T) {
	m := newPick()
	if m.cur != 0 {
		t.Fatalf("cursor at %d", m.cur)
	}
	press(m, tea.KeyDown)
	if m.cur != 2 {
		t.Fatalf("↓: cursor at %d, want 2 (row 1 has none free)", m.cur)
	}
	press(m, tea.KeyDown)
	press(m, tea.KeyUp)
	if m.cur != 0 {
		t.Fatalf("↓↑: cursor at %d", m.cur)
	}
	press(m, tea.KeyDown)
	if cmd := press(m, tea.KeyEnter); cmd == nil || m.chosen != 2 || m.View() != "GPU machine: 2 × NVIDIA H100 · $72.00 / hour\n" {
		t.Fatalf("enter: chosen %d, view %q", m.chosen, m.View())
	}
	for _, k := range []tea.KeyType{tea.KeyEsc, tea.KeyCtrlC} {
		m := newPick()
		if cmd := press(m, k); cmd == nil || m.chosen != -1 || m.View() != "" {
			t.Fatalf("%v: chosen %d", k, m.chosen)
		}
	}
}
