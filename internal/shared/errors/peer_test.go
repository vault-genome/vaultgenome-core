// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// several is an error made of others that does not unwrap to them.
type several []error

func (s several) Error() string  { return fmt.Sprintf("%v, %v", s[0], s[1]) }
func (s several) Parts() []error { return s }

// Whoever is at the other end is told what is wrong, and nothing of where this
// host keeps its files, however the error was made; this host's log has it all.
func TestForPeer(t *testing.T) {
	silent := errors.New("the vendor does not answer")
	kept := shared_errors.Aside(silent, "; and the one in /var/lib/x/a.json is not taken: open /var/lib/x/a.json: permission denied")
	closed := &fs.PathError{Op: "open", Path: "/var/lib/x/a.json", Err: syscall.EACCES}
	for name, tc := range map[string]struct {
		err         error
		text, peers string
	}{
		"an error of nothing of this host's": {silent, "the vendor does not answer", "the vendor does not answer"},
		"words of this host's own": {kept,
			"the vendor does not answer; and the one in /var/lib/x/a.json is not taken: open /var/lib/x/a.json: permission denied", "the vendor does not answer"},
		"a file":                                {closed, "open /var/lib/x/a.json: permission denied", "open a.json: permission denied"},
		"a file named by where it is from here": {&fs.PathError{Op: "openat", Path: "x/a.json", Err: syscall.EACCES}, "openat x/a.json: permission denied", "openat x/a.json: permission denied"},
		"no file named":                         {&fs.PathError{Op: "open", Err: syscall.ENOENT}, "open : no such file or directory", "open : no such file or directory"},
		"two files": {&os.LinkError{Op: "rename", Old: "/var/lib/x/a.tmp", New: "/var/lib/y/a.json", Err: syscall.EXDEV},
			"rename /var/lib/x/a.tmp /var/lib/y/a.json: " + syscall.EXDEV.Error(), "rename a.tmp a.json: " + syscall.EXDEV.Error()},
		"in others": {fmt.Errorf("fetch it: %w", shared_errors.Integrity("c", "it is not proved", fmt.Errorf("twice: %w: %w", kept, closed))),
			"fetch it: integrity[c]: it is not proved: twice: " + kept.Error() + ": " + closed.Error(),
			"fetch it: integrity[c]: it is not proved: twice: the vendor does not answer: open a.json: permission denied"},
		"told a second time by whoever wraps it": {shared_errors.Integrity("c", "the token: "+kept.Error(), kept),
			"integrity[c]: the token: " + kept.Error() + ": " + kept.Error(), "integrity[c]: the token: the vendor does not answer: the vendor does not answer"},
		"named by another program": {shared_errors.Naming(shared_errors.Operational("c", `"/opt/x/door" failed: no such file: '/srv/base/a.json', read under -m`, closed), "/opt/x/door", "-m", "/srv/base"),
			`operational[c]: "/opt/x/door" failed: no such file: '/srv/base/a.json', read under -m: ` + closed.Error(),
			`operational[c]: "door" failed: no such file: 'a.json', read under -m: open a.json: permission denied`},
		"a file whose error is text by now": {errors.New("kept: /var/lib/x/b571 is open to other users (mode 0755); chmod 700 it"),
			"kept: /var/lib/x/b571 is open to other users (mode 0755); chmod 700 it", "kept: b571 is open to other users (mode 0755); chmod 700 it"},
		"what another program wrote": {errors.New("Traceback:\n  File \"/srv/my models/door.py\", line 3\n(/opt/a/b), [/opt/a/c]: BASE=/srv/a:/srv/b,/srv/c; |/opt/d|; …/opt/e/f"),
			"Traceback:\n  File \"/srv/my models/door.py\", line 3\n(/opt/a/b), [/opt/a/c]: BASE=/srv/a:/srv/b,/srv/c; |/opt/d|; …/opt/e/f",
			"Traceback:\n  File \"door.py\", line 3\n(b), [c]: BASE=a:b,c; |d|; …f"},
		"a quote that does not close": {errors.New("no '/srv/a/b in /srv/c/d\nnor in '/srv/e f"), "no '/srv/a/b in /srv/c/d\nnor in '/srv/e f", "no 'b in d\nnor in 'e f"},
		"a directory":                 {errors.New("stat /srv/a/: not a directory, and //srv/b is none"), "stat /srv/a/: not a directory, and //srv/b is none", "stat a: not a directory, and b is none"},
		"the address of a file":       {errors.New("file:///srv/a.json"), "file:///srv/a.json", "file:a.json"},
		"the program of a script":     {errors.New("#!/opt/x/python: bad interpreter"), "#!/opt/x/python: bad interpreter", "#!python: bad interpreter"},
		"what names no file of this host": {errors.New("Get \"https://10.0.0.1:8443/v1/custody/lineage\" https://[::1]/v1/x http://a/b: application/json, */*, and/or, a / b, a // b, 3/4, ./x/y, ../z, ~/a, a_/b, a-/b, c++/b, 5%/b, me@/b, f(x)/b, {id}/b, \"/\", /, //"),
			"Get \"https://10.0.0.1:8443/v1/custody/lineage\" https://[::1]/v1/x http://a/b: application/json, */*, and/or, a / b, a // b, 3/4, ./x/y, ../z, ~/a, a_/b, a-/b, c++/b, 5%/b, me@/b, f(x)/b, {id}/b, \"/\", /, //",
			"Get \"https://10.0.0.1:8443/v1/custody/lineage\" https://[::1]/v1/x http://a/b: application/json, */*, and/or, a / b, a // b, 3/4, ./x/y, ../z, ~/a, a_/b, a-/b, c++/b, 5%/b, me@/b, f(x)/b, {id}/b, \"/\", /, //"},
		"files right behind a flag, a sign or a bracket": {errors.New("cc -I/opt/x/include -L/usr/lib '-isystem/opt/y' CFLAGS=-O2,-I/opt/z F=-I/opt/f @/srv/args -d@/srv/d --with-b/opt/b [door]/opt/c.py:3"),
			"cc -I/opt/x/include -L/usr/lib '-isystem/opt/y' CFLAGS=-O2,-I/opt/z F=-I/opt/f @/srv/args -d@/srv/d --with-b/opt/b [door]/opt/c.py:3", "cc -Iinclude -Llib '-isystemy' CFLAGS=-O2,-Iz F=-If @args -d@d --with-bb [door]c.py:3"},
		"what goes on with a word that looks like one": {errors.New("-3/4, -/b, --/b, -I../x/y, -I~/x/y, -I*/x, -c++/b, [a] https://[::1]/v1/x (http://[::1]/v1/x), a@/b, x/-I/y, x/@/y"),
			"-3/4, -/b, --/b, -I../x/y, -I~/x/y, -I*/x, -c++/b, [a] https://[::1]/v1/x (http://[::1]/v1/x), a@/b, x/-I/y, x/@/y", "-3/4, -/b, --/b, -I../x/y, -I~/x/y, -I*/x, -c++/b, [a] https://[::1]/v1/x (http://[::1]/v1/x), a@/b, x/-I/y, x/@/y"},
		"files with a blank in their names": {shared_errors.Naming(fmt.Errorf("no /srv/my models/base/a.json, no /srv/my models2/x: %w", &fs.PathError{Op: "open", Path: "/srv/its own/b", Err: syscall.EACCES}), "door", "--base=/srv/my models/base/", "LIBS=/srv:/srv/my models:lib"),
			"no /srv/my models/base/a.json, no /srv/my models2/x: open /srv/its own/b: permission denied", "no a.json, no my models2/x: open b: permission denied"},
		"a directory before each sign that ends a name": {shared_errors.Calling(errors.New("(/srv/r) [/srv/r] {/srv/r} </srv/r> /srv/r; /srv/r, |/srv/r| '/srv/r': /srv/r"), map[string]string{"/srv/r": "it"}),
			"(/srv/r) [/srv/r] {/srv/r} </srv/r> /srv/r; /srv/r, |/srv/r| '/srv/r': /srv/r", "(it) [it] {it} <it> it; it, |it| 'it': it"},
		"a text that begins with a file": {errors.New("/srv/a/b: no such file"), "/srv/a/b: no such file", "b: no such file"},
		"a file and its new name": {&os.LinkError{Op: "rename", Old: "/srv/my models/a.part", New: "/srv/its own/a.json", Err: syscall.EACCES},
			"rename /srv/my models/a.part /srv/its own/a.json: permission denied", "rename a.part a.json: permission denied"},
		"a word that names a file and nothing else": {shared_errors.Naming(errors.New("no /srv/my models/x"), "/srv/my models"), "no /srv/my models/x", "no x"},
		"a list of files that a program was told": {shared_errors.Naming(errors.New("nothing in /srv/my models/lib nor in /opt/its own/lib"), "LIB=/srv/my models/lib:/opt/its own/lib"),
			"nothing in /srv/my models/lib nor in /opt/its own/lib", "nothing in lib nor in lib"},
		"directories called by what they are": {shared_errors.Calling(fmt.Errorf("remove /data/restores/k1/a.bin, /data: %w; /data2/x and '/data/a b'", &fs.PathError{Op: "open", Path: "/data/x.genome", Err: syscall.EACCES}),
			map[string]string{"/data/": "the bundles", "/data/restores": "the restores", "": "nothing", "/": "the root", "data": "no directory"}),
			"remove /data/restores/k1/a.bin, /data: open /data/x.genome: permission denied; /data2/x and '/data/a b'",
			"remove the restores/k1/a.bin, the bundles: open the bundles/x.genome: permission denied; x and 'the bundles/a b'"},
		"in one that does not unwrap to it": {several{closed, kept}, closed.Error() + ", " + kept.Error(), "open a.json: permission denied, the vendor does not answer"},
	} {
		if got := tc.err.Error(); got != tc.text {
			t.Errorf("%s: this host is told %q, want %q", name, got, tc.text)
		}
		if got := shared_errors.ForPeer(tc.err); got != tc.peers {
			t.Errorf("%s: the peer is told %q, want %q", name, got, tc.peers)
		}
		if got := shared_errors.ForPeer(errors.New(tc.peers)); got != tc.peers {
			t.Errorf("%s: told once more it is %q, want %q", name, got, tc.peers)
		}
	}
	if !errors.Is(shared_errors.Naming(kept, "/var/lib/x"), silent) || !errors.Is(kept, silent) {
		t.Error("the words beside an error hide what it is")
	}
}

// Whoever is at the other end may have written what an error quotes, and as much of
// it as a door takes in: what ForPeer does with that grows with its length, and not
// with the square of it.
func TestForPeer_GoesThroughALongTextOnce(t *testing.T) {
	for _, piece := range []string{"/", "a/", "]/", "a]/", "[/", "-I/", "@/", "=/", " /a", "'/a", "'/a ", "\"/a\n", "`/", "é/"} {
		done := make(chan string)
		go func() { done <- shared_errors.ForPeer(errors.New("of " + strings.Repeat(piece, 1<<20/len(piece)))) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("a mebibyte of %q: half a minute is not enough", piece)
		}
	}
	host := strings.Repeat("1", 60) // and two brackets: as far as an address goes
	for said, peers := range map[string]string{"at //[" + host + "]/x/y": "at //[" + host + "]/x/y", "at //[1" + host + "]/x/y": "at //[1" + host + "]y", "//[::1]/x/y": "//[::1]/x/y"} {
		if got := shared_errors.ForPeer(errors.New(said)); got != peers {
			t.Errorf("the peer is told %q, want %q", got, peers)
		}
	}
}
