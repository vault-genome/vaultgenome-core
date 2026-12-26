// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package copies

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// byAnswer is a way to the fleet that answers by the server asked and the
// file asked for, beside other questions, and keeps the questions.
type byAnswer struct {
	mu     sync.Mutex
	asked  []string
	answer func(ctx context.Context, server, name string) (io.ReadCloser, error)
}

func (b *byAnswer) OpenCopy(ctx context.Context, endpoint string, question []byte) (io.ReadCloser, error) {
	var q struct{ Name string }
	_ = json.Unmarshal(question, &q)
	server := strings.TrimSuffix(strings.TrimPrefix(endpoint, "https://"), ".test")
	b.mu.Lock()
	b.asked = append(b.asked, server+" "+q.Name)
	b.mu.Unlock()
	return b.answer(ctx, server, q.Name)
}

func (b *byAnswer) count(question string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, q := range b.asked {
		if q == question {
			n++
		}
	}
	return n
}

func gives(raw []byte) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }

// The server whose sentinel sealed the chain refuses a question in passing,
// and the other server, that would have the file too, is gone and holds every
// question: the file is taken at a pass soon after, and the server that is
// gone is waited for once at most. It is asked again when its time has gone
// by, and answers.
func TestRun_AServerThatIsGoneIsWaitedForOnce(t *testing.T) {
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	var (
		mu      sync.Mutex
		beat    []byte // the chain's heartbeat, as its server gives it
		lineage []byte // the lineage it names
		refuses int    // how many questions for the lineage are refused yet
		back    bool   // the other server answers again
		now     = time.Now()
	)
	const silent = 50 * time.Millisecond
	name := sentinel.LineageFile(7)
	way := &byAnswer{}
	way.answer = func(ctx context.Context, server, file string) (io.ReadCloser, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case server == "three" && !back:
			mu.Unlock()
			<-ctx.Done()
			mu.Lock()
			now = now.Add(silent)
			return nil, ctx.Err()
		case file == sentinel.HeartbeatFile && server == "one":
			return gives(beat)
		case file == name && server == "one" && refuses > 0:
			refuses--
			return nil, fmt.Errorf("%w: it is giving this holder a file", kms.ErrCopyRefused)
		case file == name:
			return gives(lineage)
		}
		return nil, kms.ErrCopyAbsent
	}
	cfg, ch := holder(t, way)
	ch.Key = theirs.Public()
	cfg.Chains = func() []Chain { return []Chain{ch} }
	cfg.Clock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	cfg.Every, cfg.Silent = 2*time.Millisecond, silent
	c, err := New(cfg)
	must(t, err)
	// names has the chain's sentinel name a lineage of its own, which its
	// server refuses the first questions for.
	names := func(what string, refused int) []byte {
		raw := []byte(`{"lineage":"` + what + `"}`)
		h := heartbeatNaming(t, theirs, ch, raw)
		mu.Lock()
		defer mu.Unlock()
		beat, lineage, refuses = h, raw, refused
		return raw
	}
	taken := func(what string, want []byte) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			if got, err := os.ReadFile(filepath.Join(ch.Dir, name)); err == nil && bytes.Equal(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s is not taken: it waits on the server that is gone, asked %d times", what, way.count("three "+name))
			}
		}
	}

	first := names("the first", 1)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- c.Run(ctx) }()
	taken("the file refused once", first)
	if n := way.count("three " + name); n > 1 {
		t.Errorf("the server that is gone was asked for the first file %d times", n)
	}
	time.Sleep(2 * time.Millisecond) // the next heartbeat is a later one
	taken("a file refused five times", names("the second", 5))
	before := way.count("three " + name)
	if before > 1 {
		t.Errorf("the server that is gone was asked for the second file: %d questions", before)
	}

	// Its time has gone by: it is asked again, once the others gave nothing,
	// and answers.
	mu.Lock()
	now, back = now.Add(time.Minute), true
	mu.Unlock()
	time.Sleep(2 * time.Millisecond)
	taken("a file only the other server gives", names("the third", 1<<30))
	if n := way.count("three " + name); n != before+1 {
		t.Errorf("the server that answers again was asked %d times", n-before)
	}
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose context ended: %v", err)
	}
}

// The last heartbeat of a primary that is gone is with whoever heard it. Its
// server leaves the question for it unanswered, and the others are asked once
// the pass after that question is due, for no longer is waited: all of them,
// because the first may have no more than the copy does. While the server
// gives its heartbeat, or its answer is not late, no other is asked.
func TestRun_TheLastHeartbeatOfAServerThatIsGone(t *testing.T) {
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	var (
		mu   sync.Mutex
		gone bool // the server that sealed the chain answers no more
		now  = time.Date(2026, time.December, 25, 23, 45, 28, 0, time.UTC)
	)
	way := &byAnswer{}
	cfg, ch := holder(t, way)
	ch.Key = theirs.Public()
	ch.Sources = append(ch.Sources, Source{Server: 4, Endpoint: "https://four.test", Sentinel: "sentinel-4444444444444444"})
	copied := heartbeatNaming(t, theirs, ch, nil)
	time.Sleep(2 * time.Millisecond) // the next heartbeat is a later one
	last := heartbeatNaming(t, theirs, ch, nil)
	way.answer = func(ctx context.Context, server, file string) (io.ReadCloser, error) {
		mu.Lock()
		gone := gone
		mu.Unlock()
		switch {
		case gone && server == "one":
			<-ctx.Done()
			return nil, ctx.Err()
		case file != sentinel.HeartbeatFile:
			return nil, kms.ErrCopyAbsent
		case gone && server == "four": // it heard one more before the loss
			return gives(last)
		}
		return gives(copied)
	}
	cfg.Chains = func() []Chain { return []Chain{ch} }
	cfg.Clock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	goes := func(by time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(by)
	}
	cfg.Every, cfg.Silent = 2*time.Millisecond, time.Hour
	c, err := New(cfg)
	must(t, err)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- c.Run(ctx) }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	holds := func(want []byte) bool {
		got, err := os.ReadFile(filepath.Join(ch.Dir, sentinel.HeartbeatFile))
		return err == nil && bytes.Equal(got, want)
	}
	own, others := "one "+sentinel.HeartbeatFile, func() int {
		return way.count("three "+sentinel.HeartbeatFile) + way.count("four "+sentinel.HeartbeatFile)
	}
	until("the copy does not hold the heartbeat its own server gives", func() bool { return holds(copied) && way.count(own) > 5 })

	// The server is lost with a question on its way. Until that is late, no
	// other is asked.
	mu.Lock()
	gone = true
	mu.Unlock()
	asked := -1
	until("the server is asked on although it does not answer", func() bool {
		before := asked
		asked = way.count(own)
		time.Sleep(20 * cfg.Every)
		return asked == before
	})
	before := others()
	goes(cfg.Every - 1)
	time.Sleep(20 * cfg.Every)
	if n := others(); n != before {
		t.Fatalf("the others were asked %d times before the answer was late", n-before)
	}

	// It is late: the newest the others have is in the copy, long before the
	// server is given up.
	goes(1)
	until("the last heartbeat of the server that is gone is not taken from the one that heard it", func() bool { return holds(last) })
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose context ended: %v", err)
	}
}

// Of the others the one that heard the most is taken at its word, wherever it
// stands among them, and asked for the sentinel's report of a compromise. The
// server whose sentinel sealed the chain has its last word: once it gave its
// heartbeat, no other is asked.
func TestPass_OfTheOthersTheNewestHeartbeat(t *testing.T) {
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	way := &byAnswer{}
	cfg, ch := holder(t, way)
	ch.Key = theirs.Public()
	ch.Sources = append(ch.Sources, Source{Server: 4, Endpoint: "https://four.test", Sentinel: "sentinel-4444444444444444"},
		Source{Server: 5, Endpoint: "https://five.test", Sentinel: "sentinel-5555555555555555"})
	var said [][]byte
	for range 3 {
		said = append(said, heartbeatNaming(t, theirs, ch, nil))
		time.Sleep(2 * time.Millisecond) // the next heartbeat is a later one
	}
	has, gone := map[string][]byte{}, ""
	way.answer = func(_ context.Context, server, file string) (io.ReadCloser, error) {
		if server == gone {
			return nil, errors.New("no route to it")
		}
		if raw := has[server]; file == sentinel.HeartbeatFile && raw != nil {
			return gives(raw)
		}
		return nil, kms.ErrCopyAbsent
	}
	cfg.Chains = func() []Chain { return []Chain{ch} }
	c, err := New(cfg)
	must(t, err)
	taken := ch.name() + "/" + sentinel.HeartbeatFile
	for _, tc := range []struct {
		what  string
		has   map[string][]byte
		gone  string // who cannot be asked
		holds []byte
		taken int    // how often the pass says it took a heartbeat
		asked string // whom it asks for a heartbeat, one after another
		from  string // whom it asks for a report of a compromise
	}{
		{"the first of the others has the oldest", map[string][]byte{"three": said[0], "four": said[1], "five": said[0]}, "", said[1], 1, "one three four five", "four"},
		{"none has a newer one than the copy", map[string][]byte{"three": said[0], "five": said[1]}, "", said[1], 0, "one three four five", "five"},
		{"its own server gives it", map[string][]byte{"one": said[2], "three": said[1]}, "", said[2], 1, "one", "one"},
		{"its own server gives it again", map[string][]byte{"one": said[2], "three": said[1]}, "", said[2], 0, "one", "one"},
		{"nobody has one", nil, "", said[2], 0, "one three four five", ""},
		{"one of the others is gone too, and one has it", map[string][]byte{"three": said[1]}, "four", said[2], 0, "one three four five", "three"},
	} {
		has, gone, way.asked = tc.has, tc.gone, nil
		rep := c.Pass(context.Background())
		var asked, from []string
		for _, q := range way.asked {
			switch server, file, _ := strings.Cut(q, " "); file {
			case sentinel.HeartbeatFile:
				asked = append(asked, server)
			case sentinel.CompromiseFile:
				from = append(from, server)
			}
		}
		got, err := os.ReadFile(filepath.Join(ch.Dir, sentinel.HeartbeatFile))
		must(t, err)
		times := 0
		for _, file := range rep.Taken {
			if file == taken {
				times++
			}
		}
		if !bytes.Equal(got, tc.holds) || times != tc.taken || len(rep.Missed)+len(rep.Refused) != 0 {
			t.Errorf("%s: the copy holds what it should: %v; the pass: %+v", tc.what, bytes.Equal(got, tc.holds), rep)
		}
		if strings.Join(asked, " ") != tc.asked || strings.Join(from, " ") != tc.from {
			t.Errorf("%s: %q were asked for the heartbeat and %q for a report; want %q and %q", tc.what, asked, from, tc.asked, tc.from)
		}
	}
}

// An answer that came is not late, however long the server is not asked again;
// and once the server gives none, the others are asked.
func TestCopier_TheOthersAreAskedWhileTheServerGivesNone(t *testing.T) {
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	way := &byAnswer{}
	cfg, ch := holder(t, way)
	ch.Key = theirs.Public()
	said, given := heartbeatNaming(t, theirs, ch, nil), true
	way.answer = func(_ context.Context, server, file string) (io.ReadCloser, error) {
		if server == "one" && file == sentinel.HeartbeatFile && given {
			return gives(said)
		}
		return nil, kms.ErrCopyAbsent
	}
	now := time.Date(2026, time.December, 25, 23, 45, 28, 0, time.UTC)
	cfg.Clock = func() time.Time { return now }
	cfg.Chains = func() []Chain { return []Chain{ch} }
	c, err := New(cfg)
	must(t, err)
	others := func() int {
		c.others(context.Background(), ch, &Report{})
		return way.count("three " + sentinel.HeartbeatFile)
	}
	if n := others(); n != 1 {
		t.Fatalf("before the server was asked, another was %d times", n)
	}
	c.own(context.Background(), ch, &Report{})
	now = now.Add(time.Hour)
	if n := others(); n != 1 {
		t.Fatalf("the server gave its heartbeat, and another was asked for it %d times", n-1)
	}
	given = false
	c.own(context.Background(), ch, &Report{})
	if n := others(); n != 2 {
		t.Fatalf("the server gave no heartbeat, and another was asked for it %d times", n-1)
	}
}

// When the others are asked for the heartbeat of a server's own chain.
func TestSpeaking_Silent(t *testing.T) {
	at := time.Date(2026, time.December, 25, 23, 45, 28, 0, time.UTC)
	const every = 2 * time.Second
	for name, tc := range map[string]struct {
		does speaking
		want bool
	}{
		"it was never asked":                          {speaking{}, true},
		"it gave none":                                {speaking{gave: false}, true},
		"it gave none, and is asked again":            {speaking{gave: false, asked: at}, true},
		"it gave one":                                 {speaking{gave: true}, false},
		"it gave one, and is asked again":             {speaking{gave: true, asked: at}, false},
		"it gave one, and its answer is not late yet": {speaking{gave: true, asked: at.Add(-every + 1)}, false},
		"it gave one, and its answer is late":         {speaking{gave: true, asked: at.Add(-every)}, true},
	} {
		if got := tc.does.silent(at, every); got != tc.want {
			t.Errorf("%s: silent is %v", name, got)
		}
	}
}

// Who is asked for a file after what the last question to a server came to, and
// why one is not. A server that gave the file, or said that it holds none, or
// refused the question, is there. One that gave no answer is asked for nothing,
// for three times as long as it was waited for, but the heartbeat of its own
// chain, and is the last one asked from then on: at once, when it was not
// waited for at all.
func TestCopier_WhomItAsks(t *testing.T) {
	var (
		now    = time.Date(2026, time.December, 25, 13, 0, 0, 0, time.UTC)
		answer error
		waits  time.Duration
	)
	way := &byAnswer{answer: func(context.Context, string, string) (io.ReadCloser, error) {
		now = now.Add(waits)
		if answer != nil {
			return nil, answer
		}
		return gives([]byte("a file"))
	}}
	cfg, ch := holder(t, way)
	cfg.Clock = func() time.Time { return now }
	cfg.Chains = func() []Chain { return []Chain{ch} }
	down := errors.New("no route to the server")
	record := sentinel.RecordName(4)
	for name, tc := range map[string]struct {
		last   error         // what the last question to the server of the chain came to
		waited time.Duration // and how long that took
		later  time.Duration // the time gone by since
		file   string
		ask    []uint32
		left   error
	}{
		"it gave a file":        {nil, time.Second, 0, record, []uint32{1, 3}, nil},
		"it holds no such file": {fmt.Errorf("asked: %w", kms.ErrCopyAbsent), time.Second, 0, record, []uint32{1, 3}, nil},
		"it refused":            {fmt.Errorf("asked: %w", kms.ErrCopyRefused), time.Second, 0, record, []uint32{1, 3}, nil},
		"it gave no answer":     {down, time.Second, 0, record, []uint32{3}, down},
		"it gave no answer, and a bundle is asked for":  {down, time.Second, 0, sentinel.BundleName(4), []uint32{3}, down},
		"it gave no answer, and its heartbeat is asked": {down, time.Second, 0, sentinel.HeartbeatFile, []uint32{1, 3}, nil},
		"it gave no answer, and its report is asked":    {down, time.Second, 0, sentinel.CompromiseFile, []uint32{3}, down},
		"nearly three times as long has gone by":        {down, time.Second, 3*time.Second - 1, record, []uint32{3}, down},
		"three times as long has gone by":               {down, time.Second, 3 * time.Second, record, []uint32{3, 1}, nil},
		"it was waited for longer":                      {down, 20 * time.Second, 59 * time.Second, record, []uint32{3}, down},
		"the connection was refused at once":            {down, 0, 0, record, []uint32{3, 1}, nil},
		"the clock was set back since":                  {down, time.Second, -time.Nanosecond, record, []uint32{3, 1}, nil},
	} {
		c, err := New(cfg)
		must(t, err)
		answer, waits = tc.last, tc.waited
		body, err := c.open(context.Background(), ch, ch.Sources[0], record, 0)
		if (err == nil) != (tc.last == nil) || (err != nil && !errors.Is(err, tc.last)) {
			t.Fatalf("%s: %v", name, err)
		}
		if body != nil {
			must(t, body.Close())
		}
		now = now.Add(tc.later)
		var asked []uint32
		ask, left := c.sources(ch, tc.file)
		for _, src := range ask {
			asked = append(asked, src.Server)
		}
		if !slices.Equal(asked, tc.ask) || !errors.Is(left, tc.left) {
			t.Errorf("%s: %v are asked, and one is not because %v; want %v and %v", name, asked, left, tc.ask, tc.left)
		}
		// Its next answer ends it.
		answer, waits = kms.ErrCopyAbsent, 0
		_, _ = c.open(context.Background(), ch, ch.Sources[0], record, 0)
		if ask, left := c.sources(ch, record); len(ask) != 2 || ask[0].Server != 1 || left != nil {
			t.Errorf("%s, and then it answered: %v are asked, %v", name, ask, left)
		}
	}
	// Why a file is missed is said while its server is not asked; and of a
	// chain another server sealed it is not asked for the heartbeat either.
	c, err := New(cfg)
	must(t, err)
	answer, waits = down, time.Second
	_, _ = c.open(context.Background(), ch, ch.Sources[0], record, 0)
	another := ch
	another.Server = 3
	if ask, left := c.sources(another, sentinel.HeartbeatFile); len(ask) != 1 || ask[0].Server != 3 || !errors.Is(left, down) {
		t.Errorf("for the heartbeat of another server's chain %v are asked, %v", ask, left)
	}
	answer = kms.ErrCopyAbsent
	var rep Report
	if c.small(context.Background(), ch, record, &rep, nil) || len(rep.Missed) != 1 || !strings.Contains(rep.Missed[0], record+": no route to the server") {
		t.Errorf("a file the server that is gone would have: %+v", rep)
	}
}

// A server is waited for until it begins to answer, for as long as the
// holder's host says and no longer, and an answer that has begun is read at
// the pace it comes.
func TestCopier_HowLongAServerIsWaitedFor(t *testing.T) {
	const silent = 30 * time.Millisecond
	record := sentinel.RecordName(4)
	var asking context.Context
	way := &byAnswer{}
	cfg, ch := holder(t, way)
	cfg.Chains = func() []Chain { return []Chain{ch} }
	cfg.Silent = silent
	c, err := New(cfg)
	must(t, err)

	// It gives nothing, or gives it too late: whatever comes is cut off.
	closed := 0
	for name, comes := range map[string]func(ctx context.Context) (io.ReadCloser, error){
		"nothing": func(ctx context.Context) (io.ReadCloser, error) { <-ctx.Done(); return nil, ctx.Err() },
		"a file, too late": func(ctx context.Context) (io.ReadCloser, error) {
			<-ctx.Done()
			return counted{strings.NewReader("a file"), &closed}, nil
		},
	} {
		way.answer = func(ctx context.Context, _, _ string) (io.ReadCloser, error) { return comes(ctx) }
		body, err := c.open(context.Background(), ch, ch.Sources[0], record, 0)
		if body != nil || err == nil || !strings.Contains(err.Error(), "fleet server 1 did not begin to answer within 30ms") {
			t.Errorf("a server that gives %s: %v, %v", name, body, err)
		}
		if ask, left := c.sources(ch, record); len(ask) != 1 || left == nil {
			t.Errorf("a server that gives %s is asked again at once: %v, %v", name, ask, left)
		}
	}
	if closed != 1 {
		t.Errorf("an answer that came too late was closed %d times", closed)
	}
	// It refuses as its time runs out: an answer all the same.
	way.answer = func(ctx context.Context, _, _ string) (io.ReadCloser, error) {
		<-ctx.Done()
		return nil, kms.ErrCopyRefused
	}
	if _, err := c.open(context.Background(), ch, ch.Sources[0], record, 0); !errors.Is(err, kms.ErrCopyRefused) {
		t.Errorf("a server that refuses at the end of its time: %v", err)
	}
	if ask, _ := c.sources(ch, record); len(ask) != 2 {
		t.Errorf("a server that refused is not asked: %v", ask)
	}

	// Its answer begins at once and is read for longer than that.
	way.answer = func(ctx context.Context, _, _ string) (io.ReadCloser, error) {
		asking = ctx
		return counted{strings.NewReader("a file"), &closed}, nil
	}
	body, err := c.open(context.Background(), ch, ch.Sources[0], record, 0)
	must(t, err)
	time.Sleep(3 * silent)
	if asking.Err() != nil {
		t.Error("an answer that had begun was cut off")
	}
	raw, err := io.ReadAll(body)
	must(t, err)
	must(t, body.Close())
	if string(raw) != "a file" || closed != 2 || asking.Err() == nil {
		t.Errorf("an answer read to its end: %q, closed %d times, its question ended: %v", raw, closed-1, asking.Err())
	}

	// A holder that ends notes nothing of a server it did not wait for.
	ended, end := context.WithCancel(context.Background())
	end()
	way.answer = func(ctx context.Context, _, _ string) (io.ReadCloser, error) { return nil, ctx.Err() }
	if _, err := c.open(ended, ch, ch.Sources[0], record, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("a question whose holder ended: %v", err)
	}
	if ask, _ := c.sources(ch, record); len(ask) != 2 {
		t.Errorf("a server whose question the holder ended is not asked: %v", ask)
	}
}

// counted is an answer that counts how often it was closed.
type counted struct {
	io.Reader
	closed *int
}

func (c counted) Close() error { *c.closed++; return nil }
