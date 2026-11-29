package mcp

import (
	"testing"

	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/tooltest"
)

// build returns a function that serves o, for mcptool's tooltest (a server is
// served once, so each open builds a fresh one over the same options).
func build(o Options) tooltest.NewServer {
	return func(t testing.TB) *mcptool.Server {
		t.Helper()
		s, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

// ADR-030 §7: the server against the three probe clients.
func TestAgainstTheProbeClients(t *testing.T) {
	tooltest.ProbeMatrix(t, build(Options{Config: testConfig("sk", ""), Engine: &fakeEngine{n: 1}, Version: "test"}))
}

// ADR-021 §10: no tool returns a path that needs work_dir, and no schema or
// description holds a retired spelling. (Closed schemas are checked when the
// tools are registered.)
func TestTheSchemaContract(t *testing.T) {
	s, err := New(Options{Config: testConfig("", ""), Engine: &fakeEngine{n: 1}, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	tooltest.SchemaContract(t, s, tooltest.Contract{})
	if len(s.Tools()) != len(toolsList()) {
		t.Errorf("registered %d tools of %d", len(s.Tools()), len(toolsList()))
	}
}
