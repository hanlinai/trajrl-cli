package main

import (
	"testing"

	"pgregory.net/rapid"
)

func TestPBTOneSiteHasOneName(t *testing.T) {
	t.Setenv("TRAJRL_DIR", t.TempDir())
	t.Setenv("TRAJRL_SITE", "")
	t.Setenv("TRAJRL_TOKEN", "")
	check := func(rt *rapid.T, site, by string) {
		want := site
		if site == "https://prod.trajrl.com" {
			want = "https://trajrl.com"
		}
		if err := writePrivate(credentialsPath(), credentials{Site: site, Token: "t", Device: true}); err != nil {
			rt.Fatal(err)
		}
		if got := storedCredentials(); got == nil || got.Site != want {
			rt.Fatalf("credentials saved at %s are used at %+v, want %s", site, got, want)
		}
		flagSite := ""
		t.Setenv("TRAJRL_SITE", "")
		c := config{Site: "https://elsewhere.example"}
		switch by {
		case "flag":
			flagSite = site
		case "environment":
			t.Setenv("TRAJRL_SITE", site)
		case "config":
			c.Site = site
		}
		if err := c.save(); err != nil {
			rt.Fatal(err)
		}
		if got := siteOf(flagSite); got != want {
			rt.Fatalf("%s given by %s is %s, want %s", site, by, got, want)
		}
	}
	t.Run("seed: signed in before the site moved", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) { check(rt, "https://prod.trajrl.com", "config") })
	})
	rapid.Check(t, func(rt *rapid.T) {
		site := rapid.OneOf(
			rapid.SampledFrom([]string{"https://prod.trajrl.com", "https://trajrl.com", "http://127.0.0.1:3000"}),
			rapid.StringMatching(`https://[a-z]{1,8}\.(trajrl\.com|example)`),
		).Draw(rt, "site")
		check(rt, site, rapid.SampledFrom([]string{"flag", "environment", "config"}).Draw(rt, "by"))
	})
}
