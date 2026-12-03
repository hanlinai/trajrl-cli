package tui

import "github.com/charmbracelet/lipgloss"

type tone struct{ dark, light [3]string }

func (t tone) color() lipgloss.TerminalColor {
	if t.dark[0] == "" {
		return lipgloss.NoColor{}
	}
	return lipgloss.CompleteAdaptiveColor{
		Dark:  lipgloss.CompleteColor{TrueColor: t.dark[0], ANSI256: t.dark[1], ANSI: t.dark[2]},
		Light: lipgloss.CompleteColor{TrueColor: t.light[0], ANSI256: t.light[1], ANSI: t.light[2]},
	}
}

var (
	tokBackground = tone{}
	tokForeground = tone{}
	tokAccent     = tone{[3]string{"#FFAF00", "214", "3"}, [3]string{"#AF5F00", "130", "3"}}
	tokOnAccent   = tone{[3]string{"#121212", "233", "0"}, [3]string{"#FFFFFF", "231", "15"}}
	tokMuted      = tone{[3]string{"#8A8A8A", "245", "8"}, [3]string{"#6C6C6C", "242", "8"}}
	tokBorder     = tone{[3]string{"#3A3A3A", "237", "8"}, [3]string{"#D0D0D0", "252", "7"}}
	tokSurface    = tone{[3]string{"#262626", "235", "0"}, [3]string{"#EEEEEE", "255", "7"}}
	tokOnSurf     = tone{[3]string{"#E4E4E4", "254", "15"}, [3]string{"#1C1C1C", "234", "0"}}
	tokSuccess    = tone{[3]string{"#87D75F", "113", "2"}, [3]string{"#008700", "28", "2"}}
	tokWarning    = tone{[3]string{"#FFD75F", "221", "3"}, [3]string{"#875F00", "94", "3"}}
	tokError      = tone{[3]string{"#FF5F5F", "203", "1"}, [3]string{"#D70000", "160", "1"}}
	tokPending    = tone{[3]string{"#AF87FF", "141", "5"}, [3]string{"#5F5FAF", "61", "5"}}
	tokDisabled   = tone{[3]string{"#5F5F5F", "59", "8"}, [3]string{"#A8A8A8", "248", "7"}}
	tokFocus      = tokAccent
	tokSelected   = tokAccent
)

type theme struct {
	text, strong, muted, faint, border lipgloss.Style
	accent, accentBold, key, brand     lipgloss.Style
	sel, selDim, band, bandKey         lipgloss.Style
	ok, warn, bad, pending, disabled   lipgloss.Style
	title, titleOn, pillBad            lipgloss.Style
}

func newTheme(r *lipgloss.Renderer) theme {
	s := func() lipgloss.Style { return r.NewStyle() }
	return theme{
		text:       s().Foreground(tokForeground.color()).Background(tokBackground.color()),
		strong:     s().Foreground(tokForeground.color()).Bold(true),
		muted:      s().Foreground(tokMuted.color()),
		faint:      s().Foreground(tokDisabled.color()),
		border:     s().Foreground(tokBorder.color()),
		accent:     s().Foreground(tokAccent.color()),
		accentBold: s().Foreground(tokAccent.color()).Bold(true),
		key:        s().Foreground(tokAccent.color()).Bold(true),
		brand:      s().Foreground(tokOnAccent.color()).Background(tokAccent.color()).Bold(true),
		sel:        s().Foreground(tokOnAccent.color()).Background(tokSelected.color()).Bold(true),
		selDim:     s().Foreground(tokOnSurf.color()).Background(tokSurface.color()).Bold(true),
		band:       s().Foreground(tokMuted.color()),
		bandKey:    s().Foreground(tokAccent.color()).Bold(true),
		ok:         s().Foreground(tokSuccess.color()),
		warn:       s().Foreground(tokWarning.color()).Bold(true),
		bad:        s().Foreground(tokError.color()),
		pending:    s().Foreground(tokPending.color()),
		disabled:   s().Foreground(tokDisabled.color()),
		title:      s().Foreground(tokMuted.color()).Bold(true),
		titleOn:    s().Foreground(tokFocus.color()).Bold(true),
		pillBad:    s().Foreground(tokOnAccent.color()).Background(tokError.color()).Bold(true),
	}
}

type kind int

const (
	kNone kind = iota
	kOK
	kWarn
	kBad
	kPending
	kOff
	kUnknown
)

func (t theme) of(k kind) lipgloss.Style {
	switch k {
	case kOK:
		return t.ok
	case kWarn:
		return t.warn
	case kBad:
		return t.bad
	case kPending:
		return t.pending
	case kOff, kUnknown:
		return t.muted
	}
	return t.text
}

func glyph(k kind) string {
	switch k {
	case kOK:
		return "●"
	case kWarn:
		return "◆"
	case kBad:
		return "✗"
	case kPending:
		return "◌"
	case kOff:
		return "○"
	case kUnknown:
		return "?"
	}
	return "·"
}
