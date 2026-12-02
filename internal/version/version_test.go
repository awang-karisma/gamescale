package version

import "testing"

func TestParseAndStable(t *testing.T) {
	v, err := Parse("v1.2.3")
	if err != nil || v.Major != 1 || v.Minor != 2 || v.Patch != 3 || v.Prerelease != "" || v.IsDev() {
		t.Fatalf("Parse(v1.2.3) got %+v, err=%v", v, err)
	}
	if v.Channel() != ChannelProd {
		t.Fatalf("Channel=%s want prod", v.Channel())
	}

	vDev, err := Parse("v0.2.0-dev.12.0123abc")
	if err != nil || vDev.Major != 0 || vDev.Minor != 2 || vDev.Patch != 0 || vDev.Prerelease != "dev.12.0123abc" || !vDev.IsDev() {
		t.Fatalf("Parse(v0.2.0-dev.12.0123abc) got %+v, err=%v", vDev, err)
	}
	if vDev.Channel() != ChannelDev {
		t.Fatalf("Channel=%s want dev", vDev.Channel())
	}

	if _, err := ParseStable("v0.2.0-dev.12.abc1234"); err == nil {
		t.Fatal("ParseStable should reject prerelease tag")
	}
	if _, err := Parse("invalid"); err == nil {
		t.Fatal("Parse should reject invalid version")
	}
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.1.0", "0.1.0", 0},
		{"0.1.0", "0.2.0", -1},
		{"1.0.0", "0.9.9", 1},
		{"0.2.0-dev.9.aaa", "0.2.0-dev.10.bbb", -1},
		{"0.2.0-dev.10.aaa", "0.2.0-dev.9.zzz", 1},
		{"0.2.0-dev.10.aaa", "0.2.0", -1},
		{"0.2.0", "0.2.0-dev.10.aaa", 1},
		{"0.2.0-dev.10.0123456", "0.2.0-dev.11.0000001", -1},
		{"0.2.0-dev.10.aaa", "0.2.0-dev.10.aaa", 0},
	}

	for _, tc := range cases {
		va, err := Parse(tc.a)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.a, err)
		}
		vb, err := Parse(tc.b)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.b, err)
		}
		if got := Compare(va, vb); got != tc.want {
			t.Errorf("Compare(%q, %q) = %d; want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestBumpAndDetectBump(t *testing.T) {
	v := Version{Major: 1, Minor: 2, Patch: 3, Prerelease: "dev.1.abc"}
	if got := v.Bump(BumpPatch).String(); got != "1.2.4" {
		t.Fatalf("patch bump got %s want 1.2.4", got)
	}
	if got := v.Bump(BumpMinor).String(); got != "1.3.0" {
		t.Fatalf("minor bump got %s want 1.3.0", got)
	}
	if got := v.Bump(BumpMajor).String(); got != "2.0.0" {
		t.Fatalf("major bump got %s want 2.0.0", got)
	}

	cases := []struct {
		log  string
		want BumpType
	}{
		{"fix: fix connection timeout", BumpPatch},
		{"chore: update dependencies", BumpPatch},
		{"feat: add new protocol support", BumpMinor},
		{"feat(server): support multiple ports", BumpMinor},
		{"feat!: breaking protocol change", BumpMajor},
		{"fix(auth)!: break oauth compatibility", BumpMajor},
		{"fix: regular fix\n\nBREAKING CHANGE: change api format", BumpMajor},
		{"fix: regular fix\n\nBREAKING-CHANGE: change api format", BumpMajor},
	}

	for _, tc := range cases {
		if got := DetectBump(tc.log); got != tc.want {
			t.Errorf("DetectBump(%q) = %v; want %v", tc.log, got, tc.want)
		}
	}
}
