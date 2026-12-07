package main

import (
	"reflect"
	"testing"
)

func TestParseCommand(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
		rest []string
	}{
		{"sin argumentos", nil, "tui", nil},
		{"subcomando inventory", []string{"inventory", "--json"}, "inventory", []string{"--json"}},
		{"subcomando watch", []string{"watch"}, "watch", nil},
		{"subcomando triage", []string{"triage"}, "triage", nil},
		{"subcomando demo", []string{"demo", "--no-color"}, "demo", []string{"--no-color"}},
		{"alias --run", []string{"--run"}, "tui", nil},
		{"alias --demo", []string{"--demo", "--no-color"}, "demo", []string{"--no-color"}},
		{"alias --inventory", []string{"--inventory", "--json"}, "inventory", []string{"--json"}},
		{"alias --watch", []string{"--watch", "--once"}, "watch", []string{"--once"}},
		{"alias --triage", []string{"--triage"}, "triage", nil},
		{"alias --help corto", []string{"-h"}, "help", nil},
		{"alias --help largo", []string{"--help"}, "help", nil},
		{"alias --version", []string{"--version"}, "version", nil},
		{"flag suelto", []string{"--fixtures"}, "tui", []string{"--fixtures"}},
		{"comando desconocido", []string{"bogus"}, "bogus", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, rest := parseCommand(tc.args)
			if got != tc.want {
				t.Fatalf("comando = %q, quería %q", got, tc.want)
			}
			if len(rest) != len(tc.rest) || (len(rest) > 0 && !reflect.DeepEqual(rest, tc.rest)) {
				t.Fatalf("argumentos = %#v, quería %#v", rest, tc.rest)
			}
		})
	}
}

func TestDemoArgs(t *testing.T) {
	got := demoArgs([]string{"--no-color", "--host=x"})
	want := []string{"--fixtures", "--no-color", "--host=x"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("demoArgs = %#v, quería %#v", got, want)
	}

	if got := demoArgs(nil); !reflect.DeepEqual(got, []string{"--fixtures"}) {
		t.Fatalf("demoArgs sin flags = %#v", got)
	}

	for _, explicit := range []string{"--fixtures", "--fixtures=false", "-fixtures=true"} {
		if got := demoArgs([]string{explicit}); !reflect.DeepEqual(got, []string{explicit}) {
			t.Fatalf("demoArgs con %s = %#v, no debe duplicar el flag", explicit, got)
		}
	}

	flagArgs := demoArgs(nil)
	if got, rest := parseCommand(append([]string{"--demo"}, flagArgs...)); got != "demo" || !reflect.DeepEqual(rest, flagArgs) {
		t.Fatalf("--demo produce %q %#v", got, rest)
	}
	if got, rest := parseCommand(append([]string{"demo"}, flagArgs...)); got != "demo" || !reflect.DeepEqual(rest, flagArgs) {
		t.Fatalf("demo produce %q %#v", got, rest)
	}
}

func TestVersionLine(t *testing.T) {
	if version != "dev" {
		t.Fatalf("versión por defecto = %q, quería dev", version)
	}
	if got := versionLine(); got != "skad dev" {
		t.Fatalf("versionLine = %q, quería %q", got, "skad dev")
	}
}
