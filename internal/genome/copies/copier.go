// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package copies carries the copies of outboxes under a policy that names
// a fleet (ADR 0044, decision 7). A holder — a server of the fleet, or a
// custodian — takes what it lacks of each chain it keeps a copy of: from
// the server whose sentinel sealed the chain while that server answers,
// and from the other servers of the fleet when it does not. What it keeps
// is what that sentinel sealed: a heartbeat, a compromise report and every
// record under the sentinel's key and its chip's report, of the chain's
// turn under the policy; the lineage of the set of custodians it deals to,
// by the digest its heartbeat names (ADR 0044, decision 9); the shares a
// record names, and — for a server of the fleet — the bundles of the
// generations a failover under the policy may restore, by the digest the
// record names. Copying adds files and removes none. Nothing here writes a
// file: the sentinel package does.
package copies

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// DefaultEvery is the time between two passes when the holder's host says
// nothing.
const DefaultEvery = 2 * time.Second

// DefaultSilent is how long a server may leave a question unanswered when
// the holder's host says nothing: as long as the lease a fleet's rule has
// when the policy says none.
const DefaultSilent = 20 * time.Second

// quietTimes is for how many times as long as it was waited for a server that
// left a question unanswered is asked for nothing but the heartbeat of its own
// chain. So a server that is gone has no more than a part in four of the time
// a chain's files are taken in, and one that is only being started again, and
// refuses the connection at once, is asked again at the next pass.
const quietTimes = 3

// Source is a server of the fleet the files of a chain are asked of: by
// its index in the policy's fleet, and where it is reached.
type Source struct {
	Server   uint32
	Endpoint string
	// Sentinel is the key ID of that server's own sentinel, by which a
	// question calls the server it is for (sentinel.CopyQuery).
	Sentinel string
}

// Attestable is what carries a report of a sentinel's TEE: a record, a
// heartbeat, a compromise report.
type Attestable interface {
	Attested(tee.Verifier) (tee.Measurement, error)
}

// Chain is one chain a holder keeps a copy of: what the sentinel of Key
// sealed in a turn of the ring. It is the holder's host that says
// which chains these are — the chain of a turn is the one its primary's
// sentinel sealed, by the custodians' records of the ring.
type Chain struct {
	// Server is the index of the server whose sentinel sealed the chain,
	// and Key that sentinel's key as the policy names it.
	Server uint32
	Key    crypto.SuitePublicKey
	// Of is the chain of that turn as the holder's policy counts it: every
	// record, heartbeat and report kept names the turn, and the policy of the
	// ring's it was made under (sentinel.RingChain.Has).
	Of sentinel.RingChain
	// Held holds a report to the chip the policy pins for that server, and
	// to the measurements it pins for its sentinel: nil when the report is
	// held so.
	Held func(Attestable) error
	// Retention is the policy's: the bundles taken are those of the
	// generations a failover under it may restore (sentinel.Retention
	// .Named).
	Retention sentinel.Retention
	// Dir is where the holder keeps the copy: the copier makes it, at the
	// first pass over the chain, as a directory of the holder's alone.
	Dir string
	// Sources are the servers asked, in the order asked: the one whose
	// sentinel sealed the chain first.
	Sources []Source
	// Bundles: a server of the fleet takes the bundles; a custodian takes
	// records and shares, and no bundle.
	Bundles bool
}

// Opener sends a signed question for a file of a chain to a server of the
// fleet and gives its answer to be read (kms.HTTPTransport.OpenCopy).
type Opener interface {
	OpenCopy(ctx context.Context, endpoint string, question []byte) (io.ReadCloser, error)
}

// Config is what a holder carries its copies by.
type Config struct {
	// PolicySerial and PolicySHA256 are the policy, in hex, that names the
	// fleet.
	PolicySerial uint64
	PolicySHA256 string
	// Asker is the holder as the policy names it — a custodian, or a server
	// of the fleet —; SigningKey and Sign the key its questions are signed
	// under, as the policy names it, and how it signs.
	Asker      sentinel.Asker
	SigningKey crypto.SuitePublicKey
	Sign       func(msg []byte) ([]byte, error)
	// Chains are the chains the holder keeps copies of, as its host says
	// them now.
	Chains func() []Chain
	// Open sends the questions.
	Open  Opener
	Clock func() time.Time
	// Every is the time between two passes; zero selects DefaultEvery.
	Every time.Duration
	// Silent is how long a server may leave a question without the beginning
	// of an answer: it is waited for no longer. It is the lease of the
	// policy's rule: a primary silent for as long has stopped. Zero selects
	// DefaultSilent.
	Silent time.Duration
	Logger *slog.Logger
}

// Copier takes what a holder lacks of the chains it keeps copies of.
type Copier struct {
	cfg Config
	log *slog.Logger
	mu  sync.Mutex
	// held are, by chain, the generations whose record this run verified
	// and keeps, and sharesOK and bundleOK those whose shares and bundle it
	// holds. A run verifies each file once.
	held     map[string]map[uint64]sentinel.SealRecord
	sharesOK map[string]map[uint64]bool
	bundleOK map[string]map[uint64]bool
	// first is, by chain, the generation it begins with, once the shares of
	// one of its generations said it (begins).
	first map[string]uint64
	// said are the chains the holder's host said at Run's last asking, by
	// name: what the run of each chain passes over.
	said map[string]Chain
	// speaks is, by chain, what the server whose sentinel sealed it does with
	// the questions for its heartbeat (own).
	speaks map[string]speaking
	// beats has one heartbeat at a time held to the one a copy has and put
	// in its place: two runs of a chain take it (keep).
	beats sync.Mutex
	// quiet are the servers, by index, that left the last question they were
	// asked unanswered (open, sources).
	quiet map[uint32]unanswered
}

// unanswered is a question a server gave no answer to: when that was found,
// how long it had been waited for by then, and what stood in the way.
type unanswered struct {
	at     time.Time
	waited time.Duration
	why    error
}

// speaking is what a server does with the questions for the heartbeat of its
// own chain: whether it gave one when it answered last, and since when it is
// asked and has not answered; zero when it is not being asked.
type speaking struct {
	gave  bool
	asked time.Time
}

// silent says, at now, that such a server gives no heartbeat: it gave none, or
// the pass after the one that asks it is due, every after it began, and it has
// not answered yet.
func (s speaking) silent(now time.Time, every time.Duration) bool {
	return !s.gave || (!s.asked.IsZero() && now.Sub(s.asked) >= every)
}

// New is a copier under cfg.
func New(cfg Config) (*Copier, error) {
	switch {
	case cfg.PolicySerial == 0 || len(cfg.PolicySHA256) != 64:
		return nil, errors.New("copies: the policy that names the fleet, by its serial and its digest, required")
	case cfg.Sign == nil || cfg.SigningKey.Bytes == nil:
		return nil, errors.New("copies: the key the holder's questions are signed under, and how it signs, required")
	case cfg.Chains == nil || cfg.Open == nil || cfg.Clock == nil:
		return nil, errors.New("copies: the chains, what sends the questions and a clock required")
	case cfg.Every < 0 || cfg.Silent < 0:
		return nil, errors.New("copies: the time between two passes, and how long a server is waited for, must not be negative")
	}
	if cfg.Every == 0 {
		cfg.Every = DefaultEvery
	}
	if cfg.Silent == 0 {
		cfg.Silent = DefaultSilent
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Copier{cfg: cfg, log: log, held: map[string]map[uint64]sentinel.SealRecord{}, sharesOK: map[string]map[uint64]bool{},
		bundleOK: map[string]map[uint64]bool{}, first: map[string]uint64{}, speaks: map[string]speaking{}, quiet: map[uint32]unanswered{}}, nil
}

// Report is what a pass took, what came and was not kept, and what no
// server gave.
type Report struct {
	// Taken are the files the pass kept, as "<chain>/<name>".
	Taken []string
	// Refused are the files that came and were not kept, and why.
	Refused []string
	// Missed are the files no server gave this pass, and why.
	Missed []string
}

// name is the chain as reports and the copier's books name it
// (sentinel.RingChain.Name).
func (ch Chain) name() string {
	return ch.Of.Name(sentinel.KeyID(ch.Key))
}

// Pass takes, once, what the holder lacks of every chain it keeps a copy
// of. It is for tests: a program keeps its copies with Run.
func (c *Copier) Pass(ctx context.Context) Report {
	var rep Report
	for _, ch := range c.cfg.Chains() {
		c.chain(ctx, ch, &rep)
	}
	return rep
}

// Run keeps the copies until ctx ends: every chain the holder's host says
// (Chains) on runs of its own — its heartbeat on two, its other files on
// another (keep) —, a pass of each every Every. A server that does not
// answer — the primary of a turn that is gone — holds up what it is asked
// for once, for no longer than Silent, and no heartbeat: neither one of
// another server's chain nor the last of its own, which the others are asked
// for as soon as its answer is late. The newest of every chain reaches the
// holder at its pace, and a custodian counts the lease of a turn's sentinel by
// the heartbeats its copy holds (ADR 0045, decision 5). The host is asked for
// its chains every Every; a chain it no longer says is let go, and one it
// says again is taken up anew. What came and was not kept, and what no
// server gave, is said in the log (tell).
func (c *Copier) Run(ctx context.Context) error {
	var (
		runs = map[string]context.CancelFunc{}
		wg   sync.WaitGroup
	)
	defer func() {
		for _, stop := range runs {
			stop()
		}
		wg.Wait()
	}()
	for {
		said := map[string]Chain{}
		for _, ch := range c.cfg.Chains() {
			said[ch.name()] = ch
		}
		c.mu.Lock()
		c.said = said
		c.mu.Unlock()
		for name, stop := range runs {
			if _, ok := said[name]; !ok {
				stop()
				delete(runs, name)
			}
		}
		for name := range said {
			if _, ok := runs[name]; ok {
				continue
			}
			chainCtx, stop := context.WithCancel(ctx)
			runs[name] = stop
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.keep(chainCtx, name)
			}()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.cfg.Every):
		}
	}
}

// keep keeps the chain of that name, as the host said it last, until ctx
// ends: its heartbeat on two runs (own, others), and its other files on a
// third (files).
func (c *Copier) keep(ctx context.Context, name string) {
	var beats sync.WaitGroup
	beats.Go(func() { c.every(ctx, name, c.own) })
	beats.Go(func() { c.every(ctx, name, c.others) })
	c.every(ctx, name, c.files)
	beats.Wait()
}

// own asks the server whose sentinel sealed the chain for its heartbeat, and
// notes what it does with the question (speaking).
func (c *Copier) own(ctx context.Context, ch Chain, rep *Report) {
	name, asked := ch.name(), c.cfg.Clock()
	c.mu.Lock()
	c.speaks[name] = speaking{gave: c.speaks[name].gave, asked: asked}
	c.mu.Unlock()
	_, gave := c.beat(ctx, ch.askedOf(func(s Source) bool { return s.Server == ch.Server }), rep)
	c.mu.Lock()
	c.speaks[name] = speaking{gave: gave}
	c.mu.Unlock()
}

// others asks the chain's other sources for that heartbeat, while the server
// itself gives none. They have a run of their own: a server the ring may move
// to has no heartbeat before it does, the others are asked for it all the
// while, one of them may be the primary that is gone, and the first word of
// the turn's sentinel waits on none of them.
func (c *Copier) others(ctx context.Context, ch Chain, rep *Report) {
	now := c.cfg.Clock()
	c.mu.Lock()
	silent := c.speaks[ch.name()].silent(now, c.cfg.Every)
	c.mu.Unlock()
	if silent {
		c.beat(ctx, ch.askedOf(func(s Source) bool { return s.Server != ch.Server }), rep)
	}
}

// askedOf is the chain with those of its sources that ask says.
func (ch Chain) askedOf(ask func(Source) bool) Chain {
	ch.Sources = slices.DeleteFunc(slices.Clone(ch.Sources), func(s Source) bool { return !ask(s) })
	return ch
}

// every runs pass over the chain of that name, as the host said it last,
// until ctx ends: once every Every, saying what came and was not kept, and
// what no server gave (tell).
func (c *Copier) every(ctx context.Context, name string, pass func(context.Context, Chain, *Report)) {
	var refused, missed trouble.Said
	for {
		c.mu.Lock()
		ch, ok := c.said[name]
		c.mu.Unlock()
		if ok {
			var rep Report
			pass(ctx, ch, &rep)
			if ctx.Err() != nil {
				return // what was on its way as the run ended is no trouble
			}
			c.tell(name, "a file of a copy came and was not kept", rep.Refused, &refused)
			c.tell(name, "a file of a copy was given by no server", rep.Missed, &missed)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.cfg.Every):
		}
	}
}

// tell says in the log what stood in the way of a chain's copy in a pass:
// the first of the files, with its reason, and how many they are. It is what
// an operator has of a network that is closed or a disk that is full: of the
// copy itself there is only that it grows old.
func (c *Copier) tell(chain, what string, files []string, said *trouble.Said) {
	switch {
	case len(files) > 0 && said.New(files[0], c.cfg.Clock()):
		c.log.Warn(what, slog.String("file", files[0]), slog.Int("files", len(files)))
	case len(files) == 0 && said.Over():
		c.log.Info("what stood in the way of a copy is over", slog.String("chain", chain), slog.String("was", what))
	}
}

// check says why a chain is not one this holder copies: nil when it is.
func (c *Copier) check(ch Chain) error {
	switch {
	case ch.Key.Bytes == nil || ch.Held == nil || ch.Dir == "":
		return errors.New("copies: a chain names its sentinel's key, what its reports are held to, and where it is kept")
	case ch.Of.Policy != (sentinel.PolicyName{Serial: c.cfg.PolicySerial, SHA256: c.cfg.PolicySHA256}):
		return fmt.Errorf("copies: the chain is counted under policy serial %d; this holder copies under serial %d", ch.Of.Policy.Serial, c.cfg.PolicySerial)
	}
	return nil
}

// chain is one pass over one chain: its heartbeat (beat), then what the
// heartbeat says of it (files).
func (c *Copier) chain(ctx context.Context, ch Chain, rep *Report) {
	if ours, _ := c.beat(ctx, ch, rep); ours {
		c.files(ctx, ch, rep)
	}
}

// beat is one pass over a chain's heartbeat: the newest its sentinel said
// in the chain's turn, and its compromise report beside it. It reports
// whether the chain is one this holder keeps a copy of, its place made, and
// whether a server gave a heartbeat of it.
func (c *Copier) beat(ctx context.Context, ch Chain, rep *Report) (ours, given bool) {
	name := ch.name()
	if err := c.check(ch); err != nil {
		rep.Missed = append(rep.Missed, name+": "+err.Error())
		return false, false
	}
	// The copy is the copier's to keep where its host says, and nothing
	// else makes that place: a fleet server's host and a custodian's name
	// a directory of their own for each chain, and leave it to this.
	if err := os.MkdirAll(ch.Dir, 0o700); err != nil {
		rep.Missed = append(rep.Missed, name+": the place the copy is kept in: "+err.Error())
		return false, false
	}
	from := c.heartbeat(ctx, ch, rep)
	if from != nil {
		c.compromise(ctx, ch, *from, rep)
	}
	return true, from != nil
}

// files is one pass over what the newest heartbeat of a chain its copy
// holds says of it: the lineage the heartbeat names; the records, from
// the sentinel's last word down to the chain's first; the shares of each,
// and — for a holder that takes bundles — the bundles a failover may
// restore, the newest first. Nothing before the copy holds a heartbeat of
// the chain. Once the holder has the shares of one generation it knows
// where the chain begins (begins), and asks nobody for what is before: no
// server has it in this chain, all would be asked at every pass, and one
// that is gone would hold up at each what the others give at once.
func (c *Copier) files(ctx context.Context, ch Chain, rep *Report) {
	name := ch.name()
	if c.check(ch) != nil {
		return
	}
	hb, _, err := sentinel.ReadHeartbeat(ch.Dir, ch.Key)
	if err != nil || ofChain(ch, hb.Turn(), hb) != nil {
		return
	}
	c.lineage(ctx, ch, hb, rep)
	if hb.Last == nil {
		return // nothing of the sentinel's says how far the chain goes
	}
	// Of the last word itself the sources may be behind: what is below it is
	// taken meanwhile.
	top := hb.Last.Generation
	newest, held := c.heldAt(name, top)
	if !held {
		newest, held = c.record(ctx, ch, top, rep)
	}
	if held {
		c.shares(ctx, ch, newest, rep)
	}
	for g := top; g > c.firstOf(name); {
		g--
		if _, held := c.heldAt(name, g); held {
			continue
		}
		if _, kept := c.record(ctx, ch, g, rep); !kept {
			// What the sources do not give ends the walk: they are behind, or
			// the chain begins above it, and the next pass looks again.
			break
		}
	}
	for _, rec := range c.records(name) {
		if rec.Generation != top {
			c.shares(ctx, ch, rec, rep)
		}
	}
	if ch.Bundles {
		for _, rec := range c.restorable(name, ch.Retention, hb.At) {
			if ctx.Err() != nil {
				return
			}
			c.bundle(ctx, ch, rec, rep)
		}
	}
}

// errOther marks a file that came under the chain's sentinel and is of
// another turn: an answer, and no file of this chain.
var errOther = errors.New("copies: the sentinel's, of another turn")

// errSame marks a file that came and is no newer than the one the copy
// holds: an answer, and nothing to take.
var errSame = errors.New("copies: as new as what the copy holds")

// errNext marks a file that came and is kept, or is no newer than the one the
// copy holds, while the next source may have a newer one: an answer, and the
// next is asked too.
var errNext = errors.New("copies: the next source may have a newer one")

// question is the holder's signed question to a source for a file of a
// chain, from a byte.
func (c *Copier) question(ch Chain, src Source, file string, from int64) ([]byte, error) {
	q, err := sentinel.SignCopyQuery(sentinel.CopyQuery{
		Server: src.Sentinel, SigningKey: sentinel.SigningKeyDigest(c.cfg.SigningKey),
		Sentinel: sentinel.KeyID(ch.Key), Turn: ch.Of.Turn, Name: file, From: from, At: c.cfg.Clock().UTC(),
	}, c.cfg.SigningKey, c.cfg.Sign)
	if err != nil {
		return nil, err
	}
	return sentinel.EncodeCopyQuery(q)
}

// sources are the chain's sources the holder asks for a file, all but
// itself, in their order. One that left the last question it was asked
// unanswered (open) is not among them for quietTimes as long as it was waited
// for, and comes after the others from then on: every question to a server that
// is gone holds up what is asked after it for as long as an answer is waited
// for. The first of a chain is the server whose sentinel sealed it, and that is
// the one that is gone after a failure. For its heartbeat it is asked all the
// same, and there it is found to answer again. left is why one that is left out
// gave no answer; nil when none is.
func (c *Copier) sources(ch Chain, file string) (ask []Source, left error) {
	now := c.cfg.Clock()
	c.mu.Lock()
	defer c.mu.Unlock()
	var last []Source
	for _, src := range ch.Sources {
		none, quiet := c.quiet[src.Server]
		switch {
		case c.cfg.Asker.Server != 0 && src.Server == c.cfg.Asker.Server:
		case !quiet || (src.Server == ch.Server && file == sentinel.HeartbeatFile):
			ask = append(ask, src)
		case now.Before(none.at) || now.Sub(none.at) >= quietTimes*none.waited:
			last = append(last, src)
		case left == nil:
			left = none.why
		}
	}
	return append(ask, last...), left
}

// open asks a source for a file of a chain, from a byte, and notes whether it
// answered. That it holds no such file is an answer, and so is that it does not
// give it at this question: a server that refuses is there. One that has not
// begun an answer within Silent gives none, and is waited for no longer; an
// answer that has begun is read at the pace it comes.
func (c *Copier) open(ctx context.Context, ch Chain, src Source, file string, from int64) (io.ReadCloser, error) {
	q, err := c.question(ch, src, file, from)
	if err != nil {
		return nil, err
	}
	asking, end := context.WithCancel(ctx)
	asked := c.cfg.Clock()
	limit := time.AfterFunc(c.cfg.Silent, end)
	body, err := c.cfg.Open.OpenCopy(asking, src.Endpoint, q)
	begun := limit.Stop()
	answered := err == nil || errors.Is(err, kms.ErrCopyAbsent) || errors.Is(err, kms.ErrCopyRefused)
	if !begun && (err == nil || !answered) {
		// Its time was over before it began, or as it did: what it gives is
		// cut off.
		if err == nil {
			_ = body.Close()
		}
		answered, err = false, fmt.Errorf("copies: fleet server %d did not begin to answer within %s", src.Server, c.cfg.Silent)
	}
	if ctx.Err() == nil {
		c.mu.Lock()
		if answered {
			delete(c.quiet, src.Server)
		} else {
			now := c.cfg.Clock()
			c.quiet[src.Server] = unanswered{at: now, waited: now.Sub(asked), why: err}
		}
		c.mu.Unlock()
	}
	if err != nil {
		end()
		return nil, err
	}
	return answer{ReadCloser: body, end: end}, nil
}

// answer is what a server gives, as it is read: closing it ends the question.
type answer struct {
	io.ReadCloser
	end context.CancelFunc
}

func (a answer) Close() error {
	defer a.end()
	return a.ReadCloser.Close()
}

// small asks the chain's sources, one after another, for a file that is not
// a bundle, and has keep keep the first answer it keeps: what came, read
// within what such a file may be. It says whether an answer was kept —
// written, or as new as what the copy holds (errSame from keep) — and asks
// no further once one was, unless keep has the next asked too (errNext). A
// server that holds no such file, and one that gives the sentinel's file of
// another turn (errOther from keep), answer. A server that could not be
// asked, that is not asked because it gave no answer before (sources), or
// whose answer did not come whole, is what makes the file missed, when no
// other's answer is kept. A pass whose context is done asks no further.
func (c *Copier) small(ctx context.Context, ch Chain, file string, rep *Report, keep func(src Source, raw []byte) error) bool {
	limit := sentinel.MaxPublicFileBytes(file)
	ask, last := c.sources(ch, file)
	kept := false
	for _, src := range ask {
		if ctx.Err() != nil {
			break
		}
		body, err := c.open(ctx, ch, src, file, 0)
		switch {
		case errors.Is(err, kms.ErrCopyAbsent):
			continue
		case err != nil:
			last = err
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(body, limit+1))
		_ = body.Close()
		switch {
		case err != nil:
			last = err
			continue
		case int64(len(raw)) > limit:
			rep.Refused = append(rep.Refused, fmt.Sprintf("%s/%s from fleet server %d: more than the %d bytes such a file may be", ch.name(), file, src.Server, limit))
			continue
		}
		switch err := keep(src, raw); {
		case err == nil:
			rep.Taken = append(rep.Taken, ch.name()+"/"+file)
			return true
		case errors.Is(err, errSame):
			return true
		case errors.Is(err, errNext):
			kept = true
		case !errors.Is(err, errOther):
			rep.Refused = append(rep.Refused, fmt.Sprintf("%s/%s from fleet server %d: %v", ch.name(), file, src.Server, err))
		}
	}
	if last != nil && !kept {
		rep.Missed = append(rep.Missed, fmt.Sprintf("%s/%s: %v", ch.name(), file, last))
	}
	return kept
}

// ofChain holds what came under the chain's sentinel to the chain: its
// turn, and its chip's report as the policy pins it.
func ofChain(ch Chain, turn *sentinel.RingTurn, a Attestable) error {
	if !ch.Of.Has(turn) {
		return errOther
	}
	return ch.Held(a)
}

// newer says whether heartbeat a was said after heartbeat b of the same
// sentinel: by its own clock, and of two at one moment by its number.
func newer(a, b sentinel.Heartbeat) bool {
	return a.At.After(b.At) || (a.At.Equal(b.At) && a.Seq > b.Seq)
}

// heartbeat keeps the newest heartbeat the chain's sentinel said in its
// turn, of the one the copy holds and those its sources give, and returns the
// source of the newest that came; nil when none gave one. The server whose
// sentinel sealed the chain has its last word, and once it gave that no other
// is asked. Of the others each has the last it heard itself, and all are
// asked: a word of a primary that is gone, come to a custodian later than the
// others' by way of one more copy, would have it count the silence anew.
func (c *Copier) heartbeat(ctx context.Context, ch Chain, rep *Report) *Source {
	var (
		from  *Source
		last  sentinel.Heartbeat // the newest that came, from it
		taken bool
	)
	c.small(ctx, ch, sentinel.HeartbeatFile, rep, func(src Source, raw []byte) error {
		h, err := sentinel.ParseHeartbeat(raw, ch.Key)
		if err != nil {
			return err
		}
		if err := ofChain(ch, h.Turn(), h); err != nil {
			return err
		}
		if from == nil || newer(h, last) {
			from, last = &src, h
		}
		// Held to what the copy has now: the chain's other run may have kept
		// a newer one while this answer was on its way.
		c.beats.Lock()
		defer c.beats.Unlock()
		if held, _, err := sentinel.ReadHeartbeat(ch.Dir, ch.Key); err != nil || ofChain(ch, held.Turn(), held) != nil || newer(h, held) {
			if err := sentinel.AdoptPublicFile(ch.Dir, sentinel.HeartbeatFile, raw); err != nil {
				return err
			}
			taken = true
		}
		if src.Server == ch.Server {
			return errSame
		}
		return errNext
	})
	if taken {
		rep.Taken = append(rep.Taken, ch.name()+"/"+sentinel.HeartbeatFile)
	}
	return from
}

// compromise keeps the sentinel's compromise report of the chain's turn,
// when the copy holds none: as the source that gave the newest heartbeat
// gives it.
func (c *Copier) compromise(ctx context.Context, ch Chain, src Source, rep *Report) {
	if r, _, err := sentinel.ReadCompromise(ch.Dir, ch.Key); err == nil && ofChain(ch, r.Turn(), r) == nil {
		return
	}
	one := ch
	one.Sources = []Source{src}
	c.small(ctx, one, sentinel.CompromiseFile, rep, func(_ Source, raw []byte) error {
		r, err := sentinel.ParseCompromise(raw, ch.Key)
		if err != nil {
			return err
		}
		if err := ofChain(ch, r.Turn(), r); err != nil {
			return err
		}
		return sentinel.ReplacePublicFile(ch.Dir, sentinel.CompromiseFile, raw)
	})
}

// lineage keeps the lineage of the set of custodians the chain's sentinel
// deals to, as its newest heartbeat the copy holds names it by its digest
// (ADR 0044, decisions 7 and 9): the one the copy holds, when it is that
// one, or the first a source gives that is. A heartbeat that names none
// asks for none. The digest says that it is the lineage the sentinel dealt
// by; what the set it shows is, a reader holds to the operator's policy, as
// any lineage is held (crosscloud.Custody.SetOf). It is the lineage of the
// set under the policy the heartbeat was said under, and kept by its serial.
func (c *Copier) lineage(ctx context.Context, ch Chain, hb sentinel.Heartbeat, rep *Report) {
	if hb.Custody == nil || hb.Custody.LineageSHA256 == "" {
		return
	}
	want, name := hb.Custody.LineageSHA256, sentinel.LineageFile(hb.Custody.PolicySerial)
	if raw, err := sentinel.ReadPublicFile(ch.Dir, name); err == nil && digestHex(raw) == want {
		return
	}
	c.small(ctx, ch, name, rep, func(_ Source, raw []byte) error {
		if got := digestHex(raw); got != want {
			return fmt.Errorf("copies: not the lineage the sentinel's heartbeat names: it is %.12s, the heartbeat names %.12s", got, want)
		}
		return sentinel.ReplacePublicFile(ch.Dir, name, raw)
	})
}

// digestHex is the hex SHA-256 of raw, as a heartbeat names a lineage.
func digestHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// record keeps the chain's record of generation g: the one the copy
// holds, when it is the chain's, or the first a source gives that is. It
// says whether it keeps one.
func (c *Copier) record(ctx context.Context, ch Chain, g uint64, rep *Report) (sentinel.SealRecord, bool) {
	name := ch.name()
	keep := func(rec sentinel.SealRecord) (sentinel.SealRecord, bool) {
		c.mu.Lock()
		if c.held[name] == nil {
			c.held[name] = map[uint64]sentinel.SealRecord{}
		}
		c.held[name][g] = rec
		c.mu.Unlock()
		return rec, true
	}
	rec, _, err := sentinel.ReadRecord(ch.Dir, g, ch.Key)
	if err == nil && ofChain(ch, rec.Turn(), rec) == nil {
		return keep(rec)
	}
	var took sentinel.SealRecord
	if !c.small(ctx, ch, sentinel.RecordName(g), rep, func(_ Source, raw []byte) error {
		r, err := sentinel.ParseRecord(raw, ch.Key)
		if err != nil {
			return err
		}
		if r.Generation != g {
			return fmt.Errorf("copies: the record of generation %d is under the name of generation %d", r.Generation, g)
		}
		if err := ofChain(ch, r.Turn(), r); err != nil {
			return err
		}
		// What stands under the name is no record of the chain's: the
		// sentinel's record takes its place.
		if err := sentinel.ReplacePublicFile(ch.Dir, sentinel.RecordName(g), raw); err != nil {
			return err
		}
		took = r
		return nil
	}) {
		return sentinel.SealRecord{}, false
	}
	return keep(took)
}

// shares keeps the shares a record of the chain names — every record of a
// chain of a turn names some —: those the copy holds, when they are the
// record's, or the first a source gives that are.
func (c *Copier) shares(ctx context.Context, ch Chain, rec sentinel.SealRecord, rep *Report) {
	name, g := ch.name(), rec.Generation
	if c.has(c.sharesOK, name, g) {
		return
	}
	doc, err := sentinel.CheckShares(ch.Dir, rec)
	if err != nil && !c.small(ctx, ch, sentinel.SharesName(g), rep, func(_ Source, raw []byte) error {
		var err error
		if doc, err = sentinel.CheckSharesBytes(rec, raw); err != nil {
			return err
		}
		return sentinel.ReplacePublicFile(ch.Dir, sentinel.SharesName(g), raw)
	}) {
		return
	}
	c.mark(c.sharesOK, name, g)
	c.begins(name, doc)
}

// begins notes the generation a chain begins with, as the shares of one of
// its generations say it: beside a share stands the word of its custodian
// the sentinel dealt it by, and in a turn after a move every word names the
// generation restored there, which the chain goes on from (sentinel.Word
// .Restored). The sentinel took those words under their custodians' keys and
// for that generation, and its record names the file they stand in by its
// digest. The chain of the ring's first turn begins with generation 0, and its
// words name none restored; nor do the words under a later policy of the ring
// in the turn that policy took it up in.
func (c *Copier) begins(name string, doc escrow.Shares) {
	for _, sh := range doc.Shares {
		var word struct {
			Restored *sentinel.RestoredGeneration `json:"restored"`
		}
		if len(sh.Word) == 0 || json.Unmarshal(sh.Word, &word) != nil || word.Restored == nil {
			continue
		}
		c.mu.Lock()
		c.first[name] = word.Restored.Generation + 1
		c.mu.Unlock()
		return
	}
}

// firstOf is the generation the chain begins with, 0 until it is known.
func (c *Copier) firstOf(name string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.first[name]
}

// bundle takes the bundle a record of the chain names, when the copy
// does not hold it: from the first source that has it, and on from where
// the taking stopped — in this pass or one before — with the next.
func (c *Copier) bundle(ctx context.Context, ch Chain, rec sentinel.SealRecord, rep *Report) {
	name, g := ch.name(), rec.Generation
	if c.has(c.bundleOK, name, g) {
		return
	}
	// What the copy holds under the bundle's name is held to the record
	// once a run, and taken when it is not the record's bundle.
	part, err := sentinel.TakeBundle(ch.Dir, rec)
	switch {
	case errors.Is(err, sentinel.ErrBundleHeld):
		c.mark(c.bundleOK, name, g)
		return
	case err != nil:
		rep.Missed = append(rep.Missed, fmt.Sprintf("%s/%s: %v", name, rec.Bundle, err))
		return
	}
	ask, last := c.sources(ch, rec.Bundle)
	for _, src := range ask {
		if ctx.Err() != nil {
			break
		}
		body, err := c.open(ctx, ch, src, rec.Bundle, part.Have())
		if err != nil {
			last = err
			continue
		}
		_, err = part.ReadFrom(body)
		_ = body.Close()
		if part.Have() < rec.BundleBytes {
			// It came short: the next source goes on from here.
			last = fmt.Errorf("%d of %d bytes came from fleet server %d: %v", part.Have(), rec.BundleBytes, src.Server, err)
			continue
		}
		if err := part.Keep(); err != nil {
			rep.Refused = append(rep.Refused, fmt.Sprintf("%s/%s from fleet server %d: %v", name, rec.Bundle, src.Server, err))
			return // what came is removed: the next pass begins anew
		}
		c.mark(c.bundleOK, name, g)
		rep.Taken = append(rep.Taken, name+"/"+rec.Bundle)
		return
	}
	_ = part.Close() // what came stays, for the next pass to go on from
	if last != nil {
		rep.Missed = append(rep.Missed, fmt.Sprintf("%s/%s: %v", name, rec.Bundle, last))
	}
}

// restorable are the records of the chain whose bundles the holder takes,
// the newest first: of the run of the copy's records that ends at its
// newest, one generation after another, each the child of the one before,
// those of the generations a failover under the policy may restore by the
// sentinel's last word (sentinel.Retention.Named). Until the walk has
// taken the chain down to its first generation the run is shorter, and
// what it names is the newest generations still.
func (c *Copier) restorable(name string, policy sentinel.Retention, said time.Time) []sentinel.SealRecord {
	recs := c.records(name)
	if len(recs) == 0 {
		return nil
	}
	from := len(recs) - 1
	for from > 0 && recs[from-1].Generation+1 == recs[from].Generation && recs[from].ParentBundleSHA256 == recs[from-1].BundleSHA256 {
		from--
	}
	run := recs[from:]
	named := map[uint64]bool{}
	for _, g := range policy.Named(run, said.Add(-policy.Quarantine), 0, false) {
		named[g] = true
	}
	var out []sentinel.SealRecord
	for i := len(run) - 1; i >= 0; i-- {
		if named[run[i].Generation] {
			out = append(out, run[i])
		}
	}
	return out
}

// heldAt is the record of generation g of the chain this run keeps.
func (c *Copier) heldAt(name string, g uint64) (sentinel.SealRecord, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.held[name][g]
	return rec, ok
}

// records are the records of the chain this run keeps, in the order of
// their generations.
func (c *Copier) records(name string) []sentinel.SealRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]sentinel.SealRecord, 0, len(c.held[name]))
	for _, rec := range c.held[name] {
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b sentinel.SealRecord) int { return cmp.Compare(a.Generation, b.Generation) })
	return out
}

func (c *Copier) has(of map[string]map[uint64]bool, name string, g uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return of[name][g]
}

func (c *Copier) mark(of map[string]map[uint64]bool, name string, g uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if of[name] == nil {
		of[name] = map[uint64]bool{}
	}
	of[name][g] = true
}
