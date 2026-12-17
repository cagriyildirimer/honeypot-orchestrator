package tcp

import "testing"

func TestLineCapture(t *testing.T) {
	type got struct {
		cmd    string
		approx bool
	}
	var out []got
	lc := &lineCapture{emit: func(c string, a bool) { out = append(out, got{c, a}) }}
	lc.feed([]byte("whoaim\x7f\x7fmi\r"))     // backspaces
	lc.feed([]byte("cat /et\tpasswd\r"))      // tab completion
	lc.feed([]byte("\x1b[A\r"))               // history recall
	lc.feed([]byte("rm -rf /\x15ls\r"))       // ^U kills the line
	lc.feed([]byte("echo h\xc3\xa9llo\r"))    // UTF-8
	lc.feed([]byte("\r\r"))                   // empty lines
	lc.feed([]byte("uname -a\x1bOD\x1bOC\r")) // SS3 cursor keys
	want := []got{
		{"whoami", false},
		{"cat /etpasswd", true},
		{"(edited from history)", true},
		{"ls", false},
		{"echo héllo", false},
		{"uname -a", true},
	}
	if len(out) != len(want) {
		t.Fatalf("got %v", out)
	}
	for i := range want {
		if out[i] != want[i] {
			t.Errorf("%d: got %+v want %+v", i, out[i], want[i])
		}
	}
}

func TestSandboxFilesCarryBait(t *testing.T) {
	p := newLinuxPersona("ubuntu-srv")
	files := sandboxFiles(p, "198.51.100.77")
	if len(files) != len(breadcrumbFiles) {
		t.Fatalf("got %d bait files", len(files))
	}
	for _, f := range files {
		if !breadcrumbFiles[f.Path] || len(f.Content) == 0 || f.Mode == 0 {
			t.Errorf("bad bait file %+v", f.Path)
		}
	}
}
