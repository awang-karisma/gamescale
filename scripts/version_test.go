package main

import (
	"testing"
)

func TestParseVersion(t *testing.T) {
	v, err := ParseVersion("v1.2.3")
	if err != nil || v.Major != 1 || v.Minor != 2 || v.Patch != 3 {
		t.Fatalf("ParseVersion(v1.2.3) got %v, err=%v", v, err)
	}

	v2, err := ParseVersion("0.10.4")
	if err != nil || v2.Major != 0 || v2.Minor != 10 || v2.Patch != 4 {
		t.Fatalf("ParseVersion(0.10.4) got %v, err=%v", v2, err)
	}

	if _, err := ParseVersion("invalid"); err == nil {
		t.Fatal("expected error for invalid version")
	}
}

func TestBumpVersion(t *testing.T) {
	v := Version{Major: 1, Minor: 2, Patch: 3}

	patch := v.Bump(BumpPatch)
	if patch.String() != "1.2.4" {
		t.Fatalf("patch bump got %s want 1.2.4", patch.String())
	}

	minor := v.Bump(BumpMinor)
	if minor.String() != "1.3.0" {
		t.Fatalf("minor bump got %s want 1.3.0", minor.String())
	}

	major := v.Bump(BumpMajor)
	if major.String() != "2.0.0" {
		t.Fatalf("major bump got %s want 2.0.0", major.String())
	}
}

func TestDetectBump(t *testing.T) {
	cases := []struct {
		log  string
		want BumpType
	}{
		{"fix: fix connection timeout", BumpPatch},
		{"chore: update dependencies", BumpPatch},
		{"docs: add readme", BumpPatch},
		{"feat: add new protocol support", BumpMinor},
		{"feat(server): support multiple ports", BumpMinor},
		{"feat!: breaking protocol change", BumpMajor},
		{"fix(auth)!: break oauth compatibility", BumpMajor},
		{"fix: regular fix\n\nBREAKING CHANGE: change api format", BumpMajor},
		{"fix: regular fix\n\nBREAKING-CHANGE: change api format", BumpMajor},
	}

	for _, tc := range cases {
		got := DetectBump(tc.log)
		if got != tc.want {
			t.Errorf("DetectBump(%q) = %v; want %v", tc.log, got, tc.want)
		}
	}
}
