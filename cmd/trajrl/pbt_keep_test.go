package main

import (
	"testing"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"

	"pgregory.net/rapid"
)

// Whatever happens to a sandbox: keep never starts one that its owner, its guest or its account ended; it starts one
// that the platform stopped; it stops trying what only the owner can decide; and no sandbox
// is started more than keepADay times in 24 hours.
func TestPBTKeep(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
		k := &kept{}
		state, why := "running", ""
		mayStart, needsOwner := false, false
		stops := []string{"", "suspended", "platform", "host_failed", "nobody_unlocked", "moved", "something new"}
		seen, stopSeen := false, false // a stop of the owner's and a move between two looks are told apart by nobody
		for range rapid.IntRange(1, 150).Draw(rt, "ticks") {
			now = now.Add(keepEvery)
			if state == "running" && seen {
				switch rapid.IntRange(0, 3).Draw(rt, "event") {
				case 0:
					why = rapid.SampledFrom(stops).Draw(rt, "stopped for")
					state = rapid.SampledFrom([]string{"stopped", "failed"}).Draw(rt, "state")
					mayStart = why == "platform" || why == "host_failed" || why == "nobody_unlocked" || why == "moved"
				case 1:
					state, why, mayStart = stateWaitingForKey, "", true
				}
			} else if state != "running" && !mayStart && stopSeen && rapid.IntRange(0, 4).Draw(rt, "event") == 0 {
				why = "moved"
			} else if state != "running" && rapid.IntRange(0, 9).Draw(rt, "event") == 0 {
				state, why, needsOwner, seen = "running", "", false, false
			}
			do := k.see(state, why, now)
			seen, stopSeen = seen || state == "running", state == "stopped" && !mayStart
			if do == "" {
				continue
			}
			if state == "running" || !mayStart || needsOwner {
				rt.Fatalf("%q for a sandbox that is %s (%s), needs its owner: %v", do, state, why, needsOwner)
			}
			if (do == "unlock") != (state == stateWaitingForKey) {
				rt.Fatalf("%q for a sandbox that is %s", do, state)
			}
			switch code := rapid.SampledFrom([]int{0, 0, clierr.Transport, clierr.Failed, clierr.NeedsOwner}).Draw(rt, "exit"); code {
			case 0:
				state, why, seen = "running", "", false
				k.ended(0, "")
			default:
				needsOwner = code == clierr.NeedsOwner
				k.ended(code, "")
				if state != stateWaitingForKey && rapid.Bool().Draw(rt, "the start left its own reason") {
					state, why = "failed", ""
				} else if rapid.IntRange(0, 5).Draw(rt, "its owner stops it") == 0 {
					state, why, mayStart = "stopped", "", false
				}
			}
		}
	})
	t.Run("comes back", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
			k := &kept{}
			why := rapid.SampledFrom([]string{"platform", "host_failed", "nobody_unlocked", "moved"}).Draw(rt, "stopped for")
			away := rapid.IntRange(0, 40).Draw(rt, "tries the platform does not answer")
			k.see("running", "", now)
			if rapid.Bool().Draw(rt, "its owner had to decide before") {
				now = now.Add(keepLongest)
				k.see("stopped", "platform", now)
				k.ended(clierr.NeedsOwner, "")
				now = now.Add(keepLongest)
				k.see("running", "", now)
			}
			gap, last, state, refused := time.Duration(0), now, "stopped", 0
			for tries := 0; ; now = now.Add(keepEvery) {
				if now.Sub(last) > keepLongest+keepEvery {
					rt.Fatalf("no try for %s", now.Sub(last))
				}
				if k.see(state, why, now) != "start" {
					continue
				}
				gap, last = now.Sub(last), now
				if tries++; tries > away {
					k.ended(0, "")
					break
				}
				code := clierr.Transport
				if refused < keepRefused-1 && rapid.Bool().Draw(rt, "refused") {
					code, state, why = clierr.Failed, "failed", ""
					refused++
				}
				k.ended(code, "")
			}
			if away > 12 && gap < keepLongest {
				rt.Fatalf("still a try every %s after %d", gap, away)
			}
		})
	})
	t.Run("dies again and again", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
			k, starts := &kept{}, []time.Time{}
			most := rapid.IntRange(0, 180).Draw(rt, "longest run")
			for end := now.Add(72 * time.Hour); now.Before(end); now = now.Add(keepEvery) {
				if k.see("stopped", "platform", now) != "start" {
					continue
				}
				starts = append(starts, now)
				if n := len(starts); n > keepADay && now.Sub(starts[n-1-keepADay]) < 24*time.Hour {
					rt.Fatalf("start %d is %s after start %d", n, now.Sub(starts[n-1-keepADay]), n-keepADay)
				}
				k.ended(0, "")
				for range rapid.IntRange(0, most).Draw(rt, "minutes it runs") * 2 {
					now = now.Add(keepEvery)
					k.see("running", "", now)
				}
			}
			if len(starts) < 20 {
				rt.Fatalf("%d starts in three days", len(starts))
			}
		})
	})
	t.Run("refused", func(t *testing.T) {
		now, k, starts := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC), &kept{}, 0
		for end := now.Add(48 * time.Hour); now.Before(end); now = now.Add(keepEvery) {
			if k.see("stopped", "platform", now) == "start" {
				starts++
				k.ended(clierr.Failed, "")
			}
		}
		if starts != keepRefused {
			t.Fatalf("%d starts that are refused", starts)
		}
	})
}
