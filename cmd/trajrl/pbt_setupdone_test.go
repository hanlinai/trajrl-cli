package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Whoever gives a setup script is told how it ended: a script that failed is an error with its exit status and the end
// of its output, one that worked is not, and one that still runs or cannot be read is neither called done nor failed.
func TestPBTASetupScriptsEndIsTold(t *testing.T) {
	needPrograms(t, "sh", "tail", "sleep")
	rapid.Check(t, func(rt *rapid.T) {
		dir := t.TempDir()
		status := rapid.SampledFrom([]int{0, 0, 1, 3, 127, 255}).Draw(rt, "exit status")
		end := rapid.SampledFrom([]string{"ends", "ends", "ends", "runs on", "no systemd", "not started", "starts now"}).Draw(rt, "how")
		lines := rapid.SliceOfN(rapid.StringMatching(`[ -~]{0,30}`), 0, 40).Draw(rt, "output")
		result, state := "success", "inactive"
		if status != 0 {
			result, state = "exit-code", "failed"
		}
		if end == "runs on" {
			state = "activating"
		}
		if end == "not started" {
			state = "inactive"
			os.WriteFile(filepath.Join(dir, "setup"), nil, 0o600)
		}
		fake := fmt.Sprintf("#!/bin/sh\ncase \"$*\" in *ActiveState*) echo %s ;; *Result*) echo %s ;; *) echo %d ;; esac\n", state, result, status)
		if end == "starts now" {
			os.WriteFile(filepath.Join(dir, "setup"), nil, 0o600)
			fake = fmt.Sprintf("#!/bin/sh\nrm -f %s/setup\ncase \"$*\" in *ActiveState*) echo inactive ;; *Result*) echo success ;; *) echo 0 ;; esac\n", dir)
		}
		if end == "no systemd" {
			fake = "#!/bin/sh\nexit 1\n"
		}
		os.WriteFile(filepath.Join(dir, "systemctl"), []byte(fake), 0o755)
		os.WriteFile(filepath.Join(dir, "setup.log"), []byte(strings.Join(append(lines, ""), "\n")), 0o600)
		cmd := exec.Command("sh", "-c", setupState(dir, 0*time.Second))
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		out, err := cmd.Output()
		if err != nil {
			rt.Fatal(err)
		}
		said, failed := setupSaid("web", string(out))
		if want := end == "ends" && status != 0; failed != want {
			rt.Fatalf("%s with %d: failed %v: %s", end, status, failed, said)
		}
		if failed {
			if !strings.Contains(said, fmt.Sprintf("exit status %d;", status)) {
				rt.Fatalf("%d is not told: %s", status, said)
			}
			for _, l := range lines[max(len(lines)-20, 0):] {
				if !strings.Contains(said, strings.TrimSpace(l)) {
					rt.Fatalf("%q is not told: %s", l, said)
				}
			}
		}
		if done := strings.Contains(said, "is done"); done != (end == "ends" && status == 0) {
			rt.Fatalf("%s with %d: %s", end, status, said)
		}
	})
}
