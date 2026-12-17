package profiles

import (
	"strings"
	"testing"
)

func TestProfilesUseExplicitDecoyNameAllowlists(t *testing.T) {
	for profileName, profile := range Profiles {
		for _, name := range profile.NameResolution.DecoyNames {
			if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "*?") {
				t.Errorf("profile %q has unsafe decoy name %q", profileName, name)
			}
		}
	}
	windows := GetProfile("windows_server")
	if len(windows.NameResolution.DecoyNames) != 2 {
		t.Fatalf("windows decoy names = %v, want persona and SQL host", windows.NameResolution.DecoyNames)
	}
}

func TestUnknownProfileFallsBackToEmpty(t *testing.T) {
	profile := GetProfile("does-not-exist")
	if profile == nil || profile.Name != "empty" || len(profile.Services) != 0 {
		t.Fatalf("unknown profile fallback = %#v, want empty profile", profile)
	}
}
