package main

import "testing"

// TestPickVersion covers every build path we actually ship, because a wrong
// version string is a false claim on a public page.
func TestPickVersion(t *testing.T) {
	cases := []struct {
		name          string
		ldflags       string
		moduleVersion string
		want          string
	}{
		{
			name:          "goreleaser stamps ldflags, build info is devel",
			ldflags:       "0.1.3",
			moduleVersion: "(devel)",
			want:          "0.1.3",
		},
		{
			name:          "go install pkg@v0.1.3 applies no ldflags",
			ldflags:       "0.1.0", // hardcoded default
			moduleVersion: "v0.1.3",
			want:          "0.1.3",
		},
		{
			name:          "local go build is dirty, must fall back",
			ldflags:       "0.1.0",
			moduleVersion: "0.1.3+dirty",
			want:          "0.1.0",
		},
		{
			name:          "local go build with commits past the tag",
			ldflags:       "0.1.0",
			moduleVersion: "0.1.3-4-gabc123",
			want:          "0.1.0",
		},
		{
			name:          "no build info at all",
			ldflags:       "0.1.3",
			moduleVersion: "",
			want:          "0.1.3",
		},
		{
			name:          "module version without the v prefix",
			ldflags:       "0.1.0",
			moduleVersion: "0.1.3",
			want:          "0.1.3",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := pickVersion(c.ldflags, c.moduleVersion); got != c.want {
				t.Errorf("pickVersion(%q, %q) = %q, want %q",
					c.ldflags, c.moduleVersion, got, c.want)
			}
		})
	}
}
