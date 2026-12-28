package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestPBTEveryFlagWithAValueIsKnownAsOne(t *testing.T) {
	flag := regexp.MustCompile(`fs\.(\w*?)(Bool\w*|String\w*|Int\w*|Duration\w*|Var)\((?:&?[\w.]+, )?"([a-z-]+)"`)
	seen := 0
	cli := filepath.Join("..", "..", "internal", "cli")
	for _, dir := range []string{".", filepath.Join(cli, "keycmd"), filepath.Join(cli, "verifycmd")} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") || slices.Contains([]string{"setup.go", "auth.go", "skills.go"}, filepath.Base(f)) {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range flag.FindAllStringSubmatch(string(b), -1) {
				seen++
				if value := !strings.HasPrefix(m[2], "Bool"); value != slices.Contains(valueFlags, m[3]) {
					t.Errorf("%s: -%s takes a value: %v; valueFlags says otherwise", f, m[3], value)
				}
			}
		}
	}
	if seen < 40 {
		t.Fatalf("only %d flags found", seen)
	}
}
