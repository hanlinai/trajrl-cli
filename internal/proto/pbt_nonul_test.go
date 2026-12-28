package proto

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

func TestPBTOnlyTheNULsLeaveAText(t *testing.T) {
	piece := rapid.SampledFrom([]string{"\x00", `\`, `\u0000`, `\\u0000`, "u0000", `"`, "a", "\u00e9", "\n", "\x01", "\xff"})
	rapid.Check(t, func(rt *rapid.T) {
		s := strings.Join(rapid.SliceOfN(piece, 0, 8).Draw(rt, "text"), "")
		want := strings.ReplaceAll(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD"), "\x00", "")
		if got := NoNUL(s); got != want || !utf8.ValidString(got) {
			rt.Fatalf("%q became %q", s, got)
		}
		was, _ := json.Marshal(s)
		var got, plain string
		if err := json.Unmarshal([]byte(NoNULJSON(string(was))), &got); err != nil {
			rt.Fatalf("%s is no JSON any more: %v", was, err)
		}
		json.Unmarshal(was, &plain)
		if got != strings.ReplaceAll(plain, "\x00", "") {
			rt.Fatalf("%s became %q", was, got)
		}
		if broken := NoNULJSON(s); !utf8.ValidString(broken) {
			rt.Fatalf("%q became %q", s, broken)
		}
	})
}
