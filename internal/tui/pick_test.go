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

var pickHeader = []string{"MACHINE", "vCPU", "MEMORY", "GPU", "PER HOUR", "FREE", "REGION", "CPU"}

var pickRows = []Choice{
	{Cells: []string{"m-3cbae413828b7140", "4", "16 GiB", "-", "$0.05", "6", "eu-north", "INTEL XEON PLATINUM 8575C"}, Picked: "m-3cbae413828b7140 · 4 vCPU · 16 GiB · $0.05 / hour", Free: true},
	{Cells: []string{"m-77aa0c2e51d09b3f", "8", "32 GiB", "-", "$0.11", "none", "us-east", "AMD EPYC 9654"}},
	{Cells: []string{"g1", "30", "120 GiB", "2 × NVIDIA H100", "$72.00", "1", "-", "-"}, Picked: "g1 · 2 × NVIDIA H100 · $72.00 / hour", Free: true},
}

func testPick() *pick {
	r := lipgloss.NewRenderer(io.Discard)
	r.SetColorProfile(termenv.Ascii)
	return newPick("Select a machine", pickHeader, pickRows, r)
}

func press(m *pick, k tea.KeyType) tea.Cmd {
	_, cmd := m.Update(tea.KeyMsg{Type: k})
	return cmd
}

// The picker is drawn inline, not on the whole screen: its golden file
// has no fixed height.
func TestPickView(t *testing.T) {
	got := testPick().View()
	path := filepath.Join("testdata", "pick.golden")
	if *update {
		os.WriteFile(path, []byte(got), 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil || got != string(want) || strings.Contains(got, "\x1b") {
		t.Fatalf("the picker differs from %s (%v):\n%s", path, err, got)
	}
}

// ↓ skips a row with none free, enter takes the row, esc and ctrl-c
// cancel.
func TestPickKeys(t *testing.T) {
	m := testPick()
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
	if cmd := press(m, tea.KeyEnter); cmd == nil || m.chosen != 2 || m.View() != "Machine: g1 · 2 × NVIDIA H100 · $72.00 / hour\n" {
		t.Fatalf("enter: chosen %d, view %q", m.chosen, m.View())
	}
	for _, k := range []tea.KeyType{tea.KeyEsc, tea.KeyCtrlC} {
		m := testPick()
		if cmd := press(m, k); cmd == nil || m.chosen != -1 || m.View() != "" {
			t.Fatalf("%v: chosen %d", k, m.chosen)
		}
	}
}
