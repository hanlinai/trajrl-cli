//go:build unix

package main

import (
	"context"
	"os"
	"testing"

	"pgregory.net/rapid"
)

func TestPBTEndingASharedConnectionKeepsTheLocksOthersHold(t *testing.T) {
	sharedHome(t, "running")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	check := func(rt *rapid.T, name, key string, stale bool) {
		p := muxPath(name+"."+c.Domain, key)
		opened, ok := lockShared(context.Background(), p, 0)
		if !ok {
			rt.Fatal("the lock is not free to begin with")
		}
		defer opened()
		defer useShared(p)()
		if stale {
			os.WriteFile(p, nil, 0o600)
		}
		closeShared([]string{name})
		if again, ok := lockShared(context.Background(), p, 0); ok {
			again()
			rt.Fatal("a second process takes the lock the first one holds")
		}
		if alone, ok := aloneOnShared(p); ok {
			alone()
			rt.Fatal("a connection in use counts as unused")
		}
		if _, err := os.Stat(p); err == nil {
			rt.Fatal("the ended connection's socket stays")
		}
	}
	t.Run("seed: start while a connection is being opened", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) { check(rt, "web", "k", false) })
	})
	rapid.Check(t, func(rt *rapid.T) {
		check(rt, rapid.StringMatching(`[a-z][a-z0-9]{1,8}`).Draw(rt, "name"), rapid.String().Draw(rt, "key"), rapid.Bool().Draw(rt, "stale"))
	})
}
