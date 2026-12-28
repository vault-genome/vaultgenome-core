// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package copies

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var policyDigest = strings.Repeat("cd", 32)

// answers is a way to the fleet that answers every question with what its
// test says, and keeps the questions, and whom each one called.
type answers struct {
	mu     sync.Mutex
	asked  []string
	called []string
	answer func(name string) (io.ReadCloser, error)
}

func (a *answers) OpenCopy(_ context.Context, endpoint string, question []byte) (io.ReadCloser, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var q struct{ Name, Server string }
	_ = json.Unmarshal(question, &q)
	a.asked = append(a.asked, endpoint+" "+q.Name)
	a.called = append(a.called, endpoint+" "+q.Server)
	return a.answer(q.Name)
}

// answers has every question from now on answered so.
func (a *answers) answers(answer func(name string) (io.ReadCloser, error)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answer = answer
}

func (a *answers) questions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.asked...)
}

// chainOfTurn is the chain of a turn of a ring that began with the policy the
// tests' holders are under.
func chainOfTurn(turn uint64) sentinel.RingChain {
	in := sentinel.PolicyName{Serial: 7, SHA256: policyDigest}
	return sentinel.RingChain{Turn: turn, Began: in, Policy: in}
}

// holder is a fleet server's copier config, and a chain of fleet server 1's
// it copies from servers 1 and 3.
func holder(t *testing.T, open Opener) (Config, Chain) {
	t.Helper()
	mine, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	cfg := Config{PolicySerial: 7, PolicySHA256: policyDigest, Asker: sentinel.Asker{Server: 2}, SigningKey: mine.Public(), Sign: mine.Sign,
		Open: open, Clock: time.Now}
	ch := Chain{Server: 1, Key: theirs.Public(), Of: chainOfTurn(0),
		Held: func(Attestable) error { return nil }, Dir: t.TempDir(), Bundles: true,
		Sources: []Source{
			{Server: 1, Endpoint: "https://one.test", Sentinel: sentinel.KeyID(theirs.Public())},
			{Server: 2, Endpoint: "https://two.test", Sentinel: sentinel.KeyID(mine.Public())},
			{Server: 3, Endpoint: "https://three.test", Sentinel: "sentinel-3333333333333333"},
		}}
	return cfg, ch
}

// What a copier needs, and what it is given otherwise.
func TestNew(t *testing.T) {
	cfg, _ := holder(t, &answers{})
	for name, change := range map[string]func(*Config){
		"under no policy":                func(c *Config) { c.PolicySerial = 0 },
		"under a policy of no digest":    func(c *Config) { c.PolicySHA256 = "cd" },
		"with no key to sign under":      func(c *Config) { c.SigningKey = crypto.SuitePublicKey{} },
		"with nothing to sign by":        func(c *Config) { c.Sign = nil },
		"with no chains":                 func(c *Config) { c.Chains = nil },
		"with no way to the fleet":       func(c *Config) { c.Open = nil },
		"with no clock":                  func(c *Config) { c.Clock = nil },
		"with less than no time between": func(c *Config) { c.Every = -time.Second },
		"with less than no time to wait": func(c *Config) { c.Silent = -time.Second },
	} {
		bad := cfg
		bad.Chains = func() []Chain { return nil }
		change(&bad)
		if _, err := New(bad); err == nil {
			t.Errorf("a copier %s is made", name)
		}
	}
	good := cfg
	good.Chains = func() []Chain { return nil }
	c, err := New(good)
	must(t, err)
	if c.cfg.Every != DefaultEvery || DefaultEvery != 2*time.Second || c.cfg.Silent != DefaultSilent || DefaultSilent != 20*time.Second || c.log == nil {
		t.Errorf("a copier whose host says nothing passes every %s, and waits %s for a server", c.cfg.Every, c.cfg.Silent)
	}
	good.Every, good.Silent = time.Minute, 4*time.Second
	if c, err = New(good); err != nil || c.cfg.Every != time.Minute || c.cfg.Silent != 4*time.Second {
		t.Errorf("a copier told to pass every minute, and to wait 4s for a server: %v, %v, %v", c.cfg.Every, c.cfg.Silent, err)
	}
}

// A chain that is not one this holder copies is said so, and nothing is
// asked of it; a pass whose context is done asks nothing.
func TestPass_WhatIsNotAskedFor(t *testing.T) {
	way := &answers{answer: func(string) (io.ReadCloser, error) { return nil, kms.ErrCopyAbsent }}
	cfg, ch := holder(t, way)
	var chains []Chain
	cfg.Chains = func() []Chain { return chains }
	c, err := New(cfg)
	must(t, err)
	for name, change := range map[string]func(*Chain){
		"of no sentinel's key":               func(ch *Chain) { ch.Key = crypto.SuitePublicKey{} },
		"with nothing to hold reports to":    func(ch *Chain) { ch.Held = nil },
		"kept nowhere":                       func(ch *Chain) { ch.Dir = "" },
		"under another serial":               func(ch *Chain) { ch.Of.Policy.Serial = 8 },
		"under another policy of the serial": func(ch *Chain) { ch.Of.Policy.SHA256 = strings.Repeat("ef", 32) },
	} {
		bad := ch
		change(&bad)
		chains = []Chain{bad}
		rep := c.Pass(context.Background())
		if len(rep.Missed) != 1 || len(rep.Taken)+len(rep.Refused) != 0 || len(way.questions()) != 0 {
			t.Errorf("a chain %s: %+v, asked %v", name, rep, way.questions())
		}
	}
	chains = []Chain{ch}
	done, stop := context.WithCancel(context.Background())
	stop()
	if rep := c.Pass(done); len(rep.Taken)+len(rep.Refused)+len(rep.Missed) != 0 || len(way.questions()) != 0 {
		t.Errorf("a pass whose context is done: %+v, asked %v", rep, way.questions())
	}
	// Its own server is not asked of a chain: a server asks no question of
	// itself.
	c.Pass(context.Background())
	for _, q := range way.questions() {
		if strings.HasPrefix(q, "https://two.test ") {
			t.Errorf("fleet server 2 asked itself: %s", q)
		}
	}
	if got := way.questions(); len(got) != 2 || got[0] != "https://one.test heartbeat.json" || got[1] != "https://three.test heartbeat.json" {
		t.Errorf("of a chain no server holds, the heartbeat was asked as %v", got)
	}
	// Each question calls the server it goes to by that server's own
	// sentinel, whoever sealed the chain.
	for i, src := range []Source{ch.Sources[0], ch.Sources[2]} {
		if want := src.Endpoint + " " + src.Sentinel; way.called[i] != want {
			t.Errorf("the question to fleet server %d called %s, want %s", src.Server, way.called[i], want)
		}
	}
}

// A question that cannot be signed, and a server that cannot be reached,
// leave the file missed with why; what is no file of the sentinel's is
// refused, and said in the log of a run, which ends with its context.
func TestRun_WhatIsMissedAndRefused(t *testing.T) {
	way := &answers{answer: func(string) (io.ReadCloser, error) { return nil, errors.New("the line is down") }}
	cfg, ch := holder(t, way)
	cfg.Chains = func() []Chain { return []Chain{ch} }
	c, err := New(cfg)
	must(t, err)
	rep := c.Pass(context.Background())
	if len(rep.Missed) != 1 || !strings.Contains(rep.Missed[0], "heartbeat.json: the line is down") {
		t.Errorf("a heartbeat no server could be asked for: %+v", rep)
	}
	unsigned := cfg
	unsigned.Sign = func([]byte) ([]byte, error) { return nil, errors.New("the key is busy") }
	c, err = New(unsigned)
	must(t, err)
	if rep := c.Pass(context.Background()); len(rep.Missed) != 1 || !strings.Contains(rep.Missed[0], "the key is busy") || len(way.questions()) != 2 {
		t.Errorf("a question that could not be signed: %+v, asked %v", rep, way.questions())
	}

	// A run says each once, however many passes it stands for, and that it is
	// over: the first server gives no heartbeat, then something that is none,
	// then answers that it has none.
	var log lockedBuffer
	cfg.Logger, cfg.Every = slog.New(slog.NewTextHandler(&log, nil)), time.Millisecond
	c, err = New(cfg)
	must(t, err)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- c.Run(ctx) }()
	// The heartbeat is asked for on two runs, of the server that sealed the
	// chain and of the others: each says what stands in its own way.
	const missed, refused, over = `level=WARN msg="a file of a copy was given by no server"`, `level=WARN msg="a file of a copy came and was not kept"`, `level=INFO msg="what stood in the way of a copy is over"`
	says := func(line string, times int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); strings.Count(log.String(), line) < times; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the run's log does not say %d times %s:\n%s", times, line, log.String())
			}
		}
		asked := len(way.questions()) + 20
		for deadline := time.Now().Add(10 * time.Second); len(way.questions()) < asked; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the run makes no more passes")
			}
		}
		if n := strings.Count(log.String(), line); n != times {
			t.Fatalf("the run's log says %d times %s, and is to say it %d times:\n%s", n, line, times, log.String())
		}
	}
	says(missed, 2)
	way.answers(func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("no heartbeat")), nil })
	says(refused, 2)
	way.answers(func(string) (io.ReadCloser, error) { return nil, kms.ErrCopyAbsent })
	says(over, 4)
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose context ended: %v", err)
	}
	for _, line := range []string{"heartbeat.json: the line is down\" files=1", "heartbeat.json from fleet server 1"} {
		if !strings.Contains(log.String(), line) {
			t.Errorf("the run's log does not say %q:\n%s", line, log.String())
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// byChain is a way to the fleet that answers each question by the chain it
// names — the sentinel —, and counts the questions of each.
type byChain struct {
	mu      sync.Mutex
	asked   map[string]int
	answers map[string]func(ctx context.Context, name string) (io.ReadCloser, error)
}

func (b *byChain) OpenCopy(ctx context.Context, _ string, question []byte) (io.ReadCloser, error) {
	var q struct{ Sentinel, Name string }
	_ = json.Unmarshal(question, &q)
	b.mu.Lock()
	b.asked[q.Sentinel]++
	answer := b.answers[q.Sentinel]
	b.mu.Unlock()
	return answer(ctx, q.Name)
}

func (b *byChain) questions(sentinelID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.asked[sentinelID]
}

// noAnswer is a way on which no answer comes: a question stands until its
// context ends.
type noAnswer chan struct{}

func (n noAnswer) OpenCopy(ctx context.Context, _ string, _ []byte) (io.ReadCloser, error) {
	n <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

// A question on its way when a run ends comes to nothing, and that is no
// trouble: the log of a daemon that is stopped says nothing of it.
func TestRun_WhatItsEndCutsShortIsNoTrouble(t *testing.T) {
	asked := make(noAnswer, 16)
	cfg, ch := holder(t, asked)
	cfg.Chains = func() []Chain { return []Chain{ch} }
	var log lockedBuffer
	cfg.Logger = slog.New(slog.NewTextHandler(&log, nil))
	c, err := New(cfg)
	must(t, err)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- c.Run(ctx) }()
	<-asked
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose context ended: %v", err)
	}
	if said := log.String(); said != "" {
		t.Fatalf("a run that was ended with a question on its way said:\n%s", said)
	}
}

// Each chain is kept on a run of its own: a server that does not answer —
// the primary of a turn that is gone — holds up only the chain it is asked
// for, and the newest heartbeat of the other is taken pass after pass
// beside it. A chain the host no longer says is let go.
func TestRun_AChainThatDoesNotAnswerHoldsUpNoOther(t *testing.T) {
	goneKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	liveKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	way := &byChain{asked: map[string]int{}, answers: map[string]func(context.Context, string) (io.ReadCloser, error){}}
	cfg, gone := holder(t, way)
	gone.Key = goneKey.Public()
	live := gone
	live.Key, live.Dir = liveKey.Public(), t.TempDir()
	goneID, liveID := sentinel.KeyID(goneKey.Public()), sentinel.KeyID(liveKey.Public())
	var mu sync.Mutex
	heartbeat := heartbeatNaming(t, liveKey, live, nil)
	letGo := make(chan struct{}, 64)
	way.answers[goneID] = func(ctx context.Context, _ string) (io.ReadCloser, error) {
		<-ctx.Done() // a server that is gone: no answer comes
		letGo <- struct{}{}
		return nil, ctx.Err()
	}
	way.answers[liveID] = func(_ context.Context, name string) (io.ReadCloser, error) {
		mu.Lock()
		defer mu.Unlock()
		if name != sentinel.HeartbeatFile {
			return nil, kms.ErrCopyAbsent
		}
		return io.NopCloser(bytes.NewReader(heartbeat)), nil
	}
	chains := []Chain{gone, live}
	cfg.Chains = func() []Chain {
		mu.Lock()
		defer mu.Unlock()
		return chains
	}
	cfg.Every = 5 * time.Millisecond
	c, err := New(cfg)
	must(t, err)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- c.Run(ctx) }()
	holds := func(want []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		got, err := os.ReadFile(filepath.Join(live.Dir, sentinel.HeartbeatFile))
		return err == nil && bytes.Equal(got, want)
	}
	waitUntil := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s; the questions: %d of the chain that does not answer, %d of the other", what, way.questions(goneID), way.questions(liveID))
			}
		}
	}

	// The chain that does not answer is asked; the other is copied beside it.
	waitUntil("the chain that does not answer was not asked", func() bool { return way.questions(goneID) > 0 })
	mu.Lock()
	first := heartbeat
	mu.Unlock()
	waitUntil("the heartbeat of the chain that answers was not taken while the other waited", func() bool { return holds(first) })
	// A newer heartbeat is taken at a later pass, the other chain waiting still.
	time.Sleep(2 * time.Millisecond)
	mu.Lock()
	heartbeat = heartbeatNaming(t, liveKey, live, nil)
	newer := heartbeat
	mu.Unlock()
	waitUntil("the newer heartbeat of the chain that answers was not taken while the other waited", func() bool { return holds(newer) })

	// The host no longer says the chain that does not answer: it is let go
	// — the question waiting for its server ends — and asked nothing more.
	mu.Lock()
	chains = []Chain{live}
	mu.Unlock()
	select {
	case <-letGo:
	case <-time.After(10 * time.Second):
		t.Fatal("the question of the chain the host no longer says was not let go")
	}
	asked := way.questions(goneID)
	waitUntil("the chain the host no longer says was asked again", func() bool {
		before := way.questions(goneID)
		time.Sleep(50 * time.Millisecond)
		return way.questions(goneID) == before && before == asked
	})
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose context ended: %v", err)
	}
}

// A chain's heartbeat is taken on a run of its own: a record no server
// gives in time — the server asked for it is gone, and holds the question
// — holds up no heartbeat of the chain, and the newest is taken pass after
// pass beside it.
func TestRun_TheHeartbeatWaitsOnNoOtherFile(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	way := &byChain{asked: map[string]int{}, answers: map[string]func(context.Context, string) (io.ReadCloser, error){}}
	cfg, ch := holder(t, way)
	ch.Key = key.Public()
	var mu sync.Mutex
	beat := func() []byte {
		of := ch.Of.Under()
		now := time.Now().UTC()
		h, err := sentinel.SignHeartbeat(sentinel.Heartbeat{Sentinel: sentinel.KeyID(key.Public()), Seq: 1, At: now, StartedAt: now,
			Status: sentinel.StatusWatching, Last: &sentinel.Link{Generation: 1, BundleSHA256: strings.Repeat("ab", 32), SealedAt: now},
			Custody: &sentinel.HeartbeatCustody{PolicySerial: of.PolicySerial, PolicySHA256: of.PolicySHA256, Turn: &of.Turn,
				Holders: []sentinel.Holder{{Index: 1, Custodian: "custodian-1"}, {Index: 2, Custodian: "custodian-2"}, {Index: 3, Custodian: "custodian-3"}}},
			Nonce: bytes.Repeat([]byte{1}, sentinel.HeartbeatNonceBytes)}, key)
		must(t, err)
		raw, err := json.Marshal(h)
		must(t, err)
		return raw
	}
	heartbeat := beat()
	way.answers[sentinel.KeyID(key.Public())] = func(ctx context.Context, name string) (io.ReadCloser, error) {
		switch name {
		case sentinel.CompromiseFile:
			return nil, kms.ErrCopyAbsent // the sentinel reported none
		case sentinel.HeartbeatFile:
		default:
			<-ctx.Done() // the record the heartbeat names: asked of a server that is gone
			return nil, ctx.Err()
		}
		mu.Lock()
		defer mu.Unlock()
		return io.NopCloser(bytes.NewReader(heartbeat)), nil
	}
	cfg.Chains = func() []Chain { return []Chain{ch} }
	cfg.Every = 5 * time.Millisecond
	c, err := New(cfg)
	must(t, err)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- c.Run(ctx) }()
	holds := func(want []byte) bool {
		got, err := os.ReadFile(filepath.Join(ch.Dir, sentinel.HeartbeatFile))
		return err == nil && bytes.Equal(got, want)
	}
	for i := 0; i < 3; i++ {
		mu.Lock()
		want := heartbeat
		mu.Unlock()
		for deadline := time.Now().Add(10 * time.Second); !holds(want); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("heartbeat %d of the chain was not taken while its record waited", i+1)
			}
		}
		time.Sleep(2 * time.Millisecond)
		mu.Lock()
		heartbeat = beat()
		mu.Unlock()
	}
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose context ended: %v", err)
	}
}

// Of two heartbeats of one sentinel the newer is the one said later by its
// clock, and of two at one moment the one of the higher number.
func TestNewer(t *testing.T) {
	at := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		a, b sentinel.Heartbeat
		want bool
	}{
		"later":                          {sentinel.Heartbeat{At: at.Add(time.Second), Seq: 1}, sentinel.Heartbeat{At: at, Seq: 9}, true},
		"earlier":                        {sentinel.Heartbeat{At: at, Seq: 9}, sentinel.Heartbeat{At: at.Add(time.Second), Seq: 1}, false},
		"at one moment, a higher number": {sentinel.Heartbeat{At: at, Seq: 2}, sentinel.Heartbeat{At: at, Seq: 1}, true},
		"at one moment, a lower number":  {sentinel.Heartbeat{At: at, Seq: 1}, sentinel.Heartbeat{At: at, Seq: 2}, false},
		"the same":                       {sentinel.Heartbeat{At: at, Seq: 1}, sentinel.Heartbeat{At: at, Seq: 1}, false},
	} {
		if got := newer(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: newer is %v", name, got)
		}
	}
}

// The heartbeat of the server whose sentinel sealed the chain waits on no
// other server. A server the ring may move to has none before it does, and
// the others are asked for it all the while: one of them is gone, and does
// not answer. The first the server gives is in the copy beside that
// question; what the other answers late, an older one, does not take its
// place; and while the server gives its heartbeat no other is asked.
func TestRun_TheSealingServersHeartbeatWaitsOnNoOtherServer(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	way := &byServer{answers: map[string]func(context.Context) (io.ReadCloser, error){}, asked: map[string]int{}}
	cfg, ch := holder(t, way)
	ch.Key = key.Public()
	older := heartbeatNaming(t, key, ch, nil)
	time.Sleep(2 * time.Millisecond)
	first := heartbeatNaming(t, key, ch, nil)
	gives := func(raw []byte) func(context.Context) (io.ReadCloser, error) {
		return func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	}
	absent := func(context.Context) (io.ReadCloser, error) { return nil, kms.ErrCopyAbsent }
	late := make(chan struct{})
	way.set("https://one.test", absent)
	way.set("https://three.test", func(ctx context.Context) (io.ReadCloser, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-late:
			return gives(older)(ctx)
		}
	})
	cfg.Chains = func() []Chain { return []Chain{ch} }
	cfg.Every = 5 * time.Millisecond
	at0 := time.Now()
	cfg.Clock = func() time.Time { return at0 } // by which no answer is late
	c, err := New(cfg)
	must(t, err)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- c.Run(ctx) }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	holds := func(want []byte) bool {
		got, err := os.ReadFile(filepath.Join(ch.Dir, sentinel.HeartbeatFile))
		return err == nil && bytes.Equal(got, want)
	}
	until("the server that sealed the chain was asked once and no more while another did not answer", func() bool { return way.count("https://one.test") > 5 })
	way.set("https://one.test", gives(first))
	until("the first heartbeat of the chain waits on a server that does not answer", func() bool { return holds(first) })

	// The other's answer comes at last, and is older; the server that sealed
	// the chain gives nothing more that would mend the copy after it.
	asked := way.count("https://three.test")
	way.set("https://one.test", absent)
	close(late)
	until("the others are not asked while the server gives nothing", func() bool { return way.count("https://three.test") > asked+2 })
	if !holds(first) {
		t.Fatal("an older heartbeat took the place of the newer one")
	}

	// It gives its heartbeat again: no other is asked.
	way.set("https://one.test", gives(first))
	at := way.count("https://one.test")
	until("the server that sealed the chain is asked no more", func() bool { return way.count("https://one.test") > at+3 })
	asked = way.count("https://three.test")
	at = way.count("https://one.test")
	until("the server that sealed the chain is asked no more", func() bool { return way.count("https://one.test") > at+5 })
	if n := way.count("https://three.test"); n != asked {
		t.Fatalf("another server was asked %d times for a heartbeat the server that sealed the chain gives", n-asked)
	}
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose context ended: %v", err)
	}
}

// byServer answers the question for a heartbeat as each server does, by its
// address, and gives no other file.
type byServer struct {
	mu      sync.Mutex
	answers map[string]func(context.Context) (io.ReadCloser, error)
	asked   map[string]int
}

func (b *byServer) set(endpoint string, answer func(context.Context) (io.ReadCloser, error)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.answers[endpoint] = answer
}

func (b *byServer) count(endpoint string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.asked[endpoint]
}

func (b *byServer) OpenCopy(ctx context.Context, endpoint string, question []byte) (io.ReadCloser, error) {
	if !bytes.Contains(question, []byte(sentinel.HeartbeatFile)) {
		return nil, kms.ErrCopyAbsent
	}
	b.mu.Lock()
	b.asked[endpoint]++
	answer := b.answers[endpoint]
	b.mu.Unlock()
	return answer(ctx)
}
