// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// ChainCopy is where a custodian keeps its own copy of each sentinel's chain
// it tends (ADR 0042, decision 8, under the operator's next policy): every
// record of the chain as it read it, the shares of each generation, and the
// sentinel's newest heartbeat, byte for byte as the sentinel signed them;
// and each of the operator's policies it tended that chain under. A policy
// after the one a chain was dealt under tends that chain on from this copy,
// closed: what the custodian holds of it — the keys of its shares, the
// shares a re-dealing made of its generations — goes by the rules it was
// dealt under, and a replacement deals its generations anew. The outbox the
// operator copied the chain into is nobody's to keep up once the chain is
// closed, and may be cleared; this copy is the custodian's.
//
// Nothing here is secret, and nothing is trusted for being here: a record
// and a heartbeat verify under the sentinel's key and its chip's report,
// the shares by the record's commitments, and a policy under the operator's
// key, whoever reads them. Nor is anything put here that does not hold so
// where the custodian reads it: what the copy holds of a generation never
// changes, and a file put where the custodian reads the outbox, by whoever
// can write there, would stand in the copy for good — and the shares of
// that generation with it. The copy goes forward only: a heartbeat older
// than the one it holds takes nothing from it.
type ChainCopy struct {
	dir string
	// Unserved is told what this machine could not give another of its copy,
	// for a reason of its own (ServeChains, ServeChain): it is here that this
	// has to be put right, so its log is where it belongs. Nobody is told
	// when it is nil.
	Unserved func(what string, err error)
}

// sentinelIDRE is what names a sentinel's chain in the copy: a key ID as
// the sentinel's key is named (the policy's sentinel ID).
var sentinelIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)

// ringChainRE names, in the copy, the chain a fleet server's sentinel seals
// in one turn of the ring: the sentinel's ID, then the serial of the policy
// and the turn (copyName). No sentinel's key ID ends so (sentinel.KeyID).
var ringChainRE = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*)-p([0-9]{1,20})-t([0-9]{1,20})$`)

// copyName names a chain in a custodian's copy of the chains it tends: the
// ID of the sentinel that seals it, and — under a policy that names a fleet
// — the ring, by the serial of the policy it began under, and the turn with
// it (sentinel.RingChain.Name). A fleet server's sentinel seals a chain in
// each turn it is the primary of, under one key, and each goes on from where
// a move left the genome: two of them may hold records of the same generation
// numbers, and each has a place of its own in the copy.
func copyName(sentinelID string, chain *sentinel.RingChain) string {
	if chain == nil {
		return sentinelID
	}
	return chain.Name(sentinelID)
}

// ringChain reads a name of the copy as the chain of a turn of the ring:
// the sentinel that seals it, the serial of the policy the ring began under
// and the turn. False for the chain of a sentinel under a policy that names
// one standby.
func ringChain(name string) (sentinelID string, serial, turn uint64, ok bool) {
	m := ringChainRE.FindStringSubmatch(name)
	if m == nil {
		return "", 0, 0, false
	}
	serial, err := strconv.ParseUint(m[2], 10, 64)
	if err != nil {
		return "", 0, 0, false
	}
	if turn, err = strconv.ParseUint(m[3], 10, 64); err != nil {
		return "", 0, 0, false
	}
	return m[1], serial, turn, true
}

// sealsChain says whether a chain of the copy, by its name, is one this
// policy has sealed: the chain of the primary's sentinel it names — or, for
// a policy that names a fleet, the chain of a turn its ring was in under it,
// sealed by the sentinel of one of its servers: a turn from the one it takes
// the ring up in on.
func (p Policy) sealsChain(name string) bool {
	sid, serial, turn, ring := ringChain(name)
	if !ring {
		// A policy that names a fleet names no primary's sentinel: the ID of
		// the key it does not name is no chain's.
		_, primary := p.Sentinel()
		return !p.NamesFleet() && primary == name
	}
	return p.NamesFleet() && p.RingBegan().Serial == serial && turn >= p.RingFrom() && p.serverOf(sid) != 0
}

// serverOf is the index of the fleet's server whose sentinel has that ID; 0
// when the policy names none.
func (p Policy) serverOf(sentinelID string) uint32 {
	if p.Fleet == nil {
		return 0
	}
	for _, s := range p.Fleet.Servers {
		if _, id := s.SentinelKey(); id == sentinelID {
			return s.Index
		}
	}
	return 0
}

// sealedBefore says whether a chain of the copy, by its name, is one that was
// closed before this policy: of a sentinel it names neither as the primary's
// nor as the standby's; for a policy that names a fleet, of a turn of its ring
// before the one it takes the ring up in.
func (p Policy) sealedBefore(name string) bool {
	_, serial, turn, ring := ringChain(name)
	if p.NamesFleet() {
		return ring && p.RingBegan().Serial == serial && turn < p.RingFrom()
	}
	_, primary := p.Sentinel()
	_, continues, _ := p.StandbySentinel()
	return !ring && name != primary && name != continues
}

// policyFileRE names a policy kept with a chain: its serial.
var policyFileRE = regexp.MustCompile(`^policy-([0-9]{1,20})\.json$`)

// recordFileRE names a seal record of a chain: its generation.
var recordFileRE = regexp.MustCompile(`^gen-([0-9]{6,20})\.seal\.json$`)

// maxChainFileBytes bounds a file of a chain's copy that one machine gives
// another: a policy, a seal record, a heartbeat.
const maxChainFileBytes = 1 << 20

// OpenChainCopy opens the copy in dir, making the directory when there is
// none, and refuses one other users can open.
func OpenChainCopy(dir string) (*ChainCopy, error) {
	if dir == "" {
		return nil, errors.New("failover: the directory of the custodian's copy of the chains required")
	}
	if err := privateDir(dir); err != nil {
		return nil, err
	}
	return &ChainCopy{dir: dir}, nil
}

// ownFault is why the copy does not take a file, where that lies in the copy as it
// stands here and in nothing that another gave.
type ownFault struct{ error }

func (f ownFault) Unwrap() error { return f.error }

// privateDir makes dir when there is none and refuses one other users can
// open.
func privateDir(dir string) error {
	err := os.MkdirAll(dir, 0o700)
	var info os.FileInfo
	if err == nil {
		info, err = os.Stat(dir)
	}
	if err != nil {
		return fmt.Errorf("failover: the copy of the chains: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return ownFault{fmt.Errorf("failover: %s is open to other users (mode %04o); chmod 700 it", dir, perm)}
	}
	return nil
}

// Outbox is the copy of the chain of that sentinel: a directory laid out as
// the sentinel's outbox is, which the readers of the sentinel's records read
// as one — made when there is none.
func (c *ChainCopy) Outbox(sentinelID string) (string, error) {
	dir, err := c.chainDir(sentinelID)
	if err != nil {
		return "", err
	}
	if err := privateDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// chainDir is where the copy keeps the chain of that sentinel, made by
// nothing here: what reads the copy, and what is asked of it, writes
// nothing.
func (c *ChainCopy) chainDir(sentinelID string) (string, error) {
	if !sentinelIDRE.MatchString(sentinelID) {
		return "", fmt.Errorf("failover: %q names no sentinel's chain", sentinelID)
	}
	return filepath.Join(c.dir, sentinelID), nil
}

// Keep has the copy of a sentinel's chain hold, from that outbox, the
// generations given — as the custodian read them there under the
// sentinel's key —: the record of each, held to that key again as it is
// read for the copy and to the generation the custodian read, and the
// shares file of each, held to its record (sentinel.CheckSharesBytes). A
// file the copy holds already is the one that held when it was taken. It
// returns the generations of those given that the copy does not hold whole
// yet — a file not there yet, or one that does not hold now, is left for a
// later pass —, and why the first of them is not.
func (c *ChainCopy) Keep(sentinelID, outbox string, pub crypto.SuitePublicKey, chain []sentinel.SealRecord) ([]sentinel.SealRecord, error) {
	dir, err := c.Outbox(sentinelID)
	if err != nil {
		return chain, err
	}
	var (
		pending []sentinel.SealRecord
		first   error
	)
	for _, rec := range chain {
		if err := keepGeneration(dir, outbox, pub, rec); err != nil {
			pending = append(pending, rec)
			if first == nil {
				first = fmt.Errorf("failover: the copy of generation %d of the chain of %s: %w", rec.Generation, sentinelID, err)
			}
		}
	}
	return pending, first
}

// keepGeneration puts in the copy dir the record of one generation, read
// from the outbox and held to the sentinel's key and to the record the
// custodian read, and its shares file, held to that record: each that the
// copy does not hold yet.
func keepGeneration(dir, outbox string, pub crypto.SuitePublicKey, rec sentinel.SealRecord) error {
	name := sentinel.RecordName(rec.Generation)
	switch _, err := sentinel.ReadPublicFile(dir, name); {
	case errors.Is(err, sentinel.ErrAbsent):
		got, raw, err := sentinel.ReadRecord(outbox, rec.Generation, pub)
		if err != nil {
			return err
		}
		if got.KeyID != rec.KeyID || got.BundleSHA256 != rec.BundleSHA256 {
			return errors.New("the record there now is another than the one this custodian read")
		}
		if err := sentinel.AdoptPublicFile(dir, name, raw); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	if rec.Custody == nil {
		return nil
	}
	shares := sentinel.SharesName(rec.Generation)
	switch _, err := sentinel.ReadPublicFile(dir, shares); {
	case err == nil:
		return nil
	case !errors.Is(err, sentinel.ErrAbsent):
		return err
	}
	raw, err := sentinel.ReadPublicFile(outbox, shares)
	if err != nil {
		return err
	}
	if _, err := sentinel.CheckSharesBytes(rec, raw); err != nil {
		return err
	}
	return sentinel.AdoptPublicFile(dir, shares, raw)
}

// KeepHeartbeat has the copy of a sentinel's chain hold a heartbeat of the
// sentinel's — read where the custodian reads its outbox, and held to the
// sentinel's key there — when it is later than the one the copy holds:
// heartbeats keep rising across the sentinel's restarts, and an older one
// put back where the custodian reads takes nothing from the copy. held is
// the sequence of the copy's as the last call returned it, 0 to have it
// read; a heartbeat in the copy that does not verify is none of the
// sentinel's, and the one given takes its place. It returns the sequence of
// the heartbeat the copy holds then.
func (c *ChainCopy) KeepHeartbeat(sentinelID string, h sentinel.Heartbeat, raw []byte, pub crypto.SuitePublicKey, held uint64) (uint64, error) {
	dir, err := c.Outbox(sentinelID)
	if err != nil {
		return held, err
	}
	if held == 0 {
		if was, _, err := sentinel.ReadHeartbeat(dir, pub); err == nil {
			held = was.Seq
		}
	}
	if h.Seq <= held {
		return held, nil
	}
	if err := sentinel.ReplacePublicFile(dir, sentinel.HeartbeatFile, raw); err != nil {
		return held, fmt.Errorf("failover: the copy of the heartbeat of %s: %w", sentinelID, err)
	}
	return h.Seq, nil
}

// KeepPolicy keeps with the copy of a sentinel's chain the operator's policy
// it tends that chain under, once for each serial, as the custodian's other
// stores beside its keys write theirs (sharekeys.WriteFile: synced, and
// renamed into place). Another policy under a serial kept already is an
// error: one serial is one policy.
func (c *ChainCopy) KeepPolicy(sentinelID string, p Policy) error {
	if _, _, _, ring := ringChain(sentinelID); ring != p.NamesFleet() || (ring && !p.sealsChain(sentinelID)) {
		// The chain of a turn is kept with the policies the turn stood under,
		// and with no other; and a policy that names a fleet with no chain
		// but one of a turn of its own.
		return fmt.Errorf("failover: the chain %s is not one policy serial %d seals: it is not kept with that policy", sentinelID, p.Serial)
	}
	dir, err := c.Outbox(sentinelID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("policy-%d.json", p.Serial)
	have, err := os.ReadFile(filepath.Join(dir, name))
	switch {
	case err == nil:
		was, derr := decode(have)
		if derr != nil {
			return ownFault{fmt.Errorf("failover: the policy serial %d kept with the chain of %s: %w", p.Serial, sentinelID, derr)}
		}
		if !slices.Equal(was.Digest(), p.Digest()) {
			return fmt.Errorf("failover: the chain of %s is kept under another policy serial %d than this one", sentinelID, p.Serial)
		}
		return nil
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	return sharekeys.WriteFile(dir, name, raw, true)
}

// Chains are the sentinels whose chains the copy holds, in their order.
func (c *ChainCopy) Chains() ([]string, error) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil, fmt.Errorf("failover: the copy of the chains: %w", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && sentinelIDRE.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// Before is the newest policy kept with the copy of a sentinel's chain
// whose serial is below that one and which names that sentinel as the
// primary's — the policy the chain was last dealt under before —, verified
// under the operator's key: none when the copy keeps no such policy. Of the
// chain of a turn of a ring it is the last policy the turn stood under
// (Policy.sealsChain).
func (c *ChainCopy) Before(sentinelID string, serial uint64, operator crypto.SuitePublicKey, kid string) (Policy, bool, error) {
	dir, err := c.chainDir(sentinelID)
	if err != nil {
		return Policy{}, false, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{}, false, nil
	}
	if err != nil {
		return Policy{}, false, err
	}
	var best Policy
	found := false
	for _, e := range entries {
		m := policyFileRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil || n >= serial || (found && n <= best.Serial) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return Policy{}, false, err
		}
		p, err := Parse(raw, operator, kid)
		if err != nil {
			return Policy{}, false, fmt.Errorf("failover: the policy kept with the chain of %s as %s: %w", sentinelID, e.Name(), err)
		}
		if p.Serial != n {
			return Policy{}, false, fmt.Errorf("failover: the policy kept with the chain of %s as %s is serial %d", sentinelID, e.Name(), p.Serial)
		}
		if !p.sealsChain(sentinelID) {
			continue
		}
		best, found = p, true
	}
	return best, found, nil
}

// ChainBefore is a chain of a custodian's copy that was closed before the
// policy in force: under another primary's sentinel, or, of a ring that goes
// on, in a turn before the one that policy took the ring up in.
type ChainBefore struct {
	// Name is the chain's name in the copy.
	Name string
	// Policy is the last policy before the one in force that the chain was
	// sealed under, as it is kept with the copy, verified under the operator's
	// key (ChainCopy.Before): what the chain is tended and read under.
	Policy Policy
	// Turn is, under a policy that names a fleet, the turn the chain was
	// sealed in, and Server the index in that policy of the server whose
	// sentinel sealed it. Nil and 0 under a policy that names one standby.
	Turn   *uint64
	Server uint32
}

// Chain names the chain as the custodian's own log does (chainName).
func (b ChainBefore) Chain() string {
	sid := b.Name
	if b.Turn != nil {
		sid, _, _, _ = ringChain(b.Name)
	}
	return chainName(sid, b.Turn)
}

// ChainsBefore are the chains of the copy that were closed before the policy p
// (sealedBefore), by their names, each under the newest policy before p kept
// with it. A chain kept with no such policy is left out: nothing says what it
// is held to. The policy a ring's chain is kept with and p name the policy the
// ring began under alike: one that names another of that serial is an error,
// for one serial is one policy.
func (c *ChainCopy) ChainsBefore(p Policy, operator crypto.SuitePublicKey, kid string) ([]ChainBefore, error) {
	names, err := c.Chains()
	if err != nil {
		return nil, err
	}
	var out []ChainBefore
	for _, name := range names {
		if !p.sealedBefore(name) {
			continue
		}
		before, ok, err := c.Before(name, p.Serial, operator, kid)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		b := ChainBefore{Name: name, Policy: before}
		if sid, _, turn, ring := ringChain(name); ring {
			if err := p.sameRing(before); err != nil {
				return nil, fmt.Errorf("failover: the chain %s: %w", name, err)
			}
			b.Turn, b.Server = &turn, before.serverOf(sid)
		}
		out = append(out, b)
	}
	return out, nil
}

// sameRing holds a policy before this one to this one's ring: both name the
// policy it began under, and it is one policy.
func (p Policy) sameRing(before Policy) error {
	if is, was := p.RingBegan(), before.RingBegan(); is != was {
		return fmt.Errorf("policy serial %d has the ring begin under policy serial %d (%.12s), and policy serial %d under policy serial %d (%.12s)",
			p.Serial, is.Serial, is.SHA256, before.Serial, was.Serial, was.SHA256)
	}
	return nil
}

// Files are the names of what the copy of a sentinel's chain holds that
// another machine may be given of it (ADR 0042, decision 6: what one holder
// of a copy may give another): each policy the chain was tended under, each
// seal record, and the sentinel's heartbeat. The shares files stay: each is
// sealed to its custodians, and whoever takes the chain for its records
// needs none of them.
func (c *ChainCopy) Files(sentinelID string) ([]string, error) {
	dir, err := c.chainDir(sentinelID)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var policies, records, beat []string
	for _, e := range entries {
		switch name := e.Name(); {
		case !e.Type().IsRegular():
		case policyFileRE.MatchString(name):
			policies = append(policies, name)
		case recordFileRE.MatchString(name):
			records = append(records, name)
		case name == sentinel.HeartbeatFile:
			beat = append(beat, name)
		}
	}
	slices.Sort(policies)
	slices.Sort(records)
	return slices.Concat(policies, records, beat), nil
}

// gives says why no machine is given a file of that name, or of that sentinel's
// chain; nil where it is one of those the copy may hold (Files).
func (c *ChainCopy) gives(sentinelID, name string) error {
	if !policyFileRE.MatchString(name) && !recordFileRE.MatchString(name) && name != sentinel.HeartbeatFile {
		return fmt.Errorf("failover: %q is no file of a chain's copy that is given", name)
	}
	_, err := c.chainDir(sentinelID)
	return err
}

// File is one of the files of the copy of a sentinel's chain that another
// machine may be given (Files), as the copy holds it.
func (c *ChainCopy) File(sentinelID, name string) ([]byte, error) {
	if err := c.gives(sentinelID, name); err != nil {
		return nil, err
	}
	// Opened under the copy's directory, and under the chain's inside it, and
	// nowhere else (os.Root), whatever the two names are: each is held to its
	// form above, and the directories bound the reading all the same.
	copies, err := os.OpenRoot(c.dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = copies.Close() }()
	chain, err := copies.OpenRoot(sentinelID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = chain.Close() }()
	f, err := chain.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxChainFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxChainFileBytes {
		return nil, fmt.Errorf("failover: %s of the chain of %s is over %d bytes", name, sentinelID, maxChainFileBytes)
	}
	return raw, nil
}

// AdoptPolicy takes into the copy of a sentinel's chain a policy another
// holder of a copy gave of it: one the operator signed (Parse, under its
// key and key ID), of a serial below the policy in force, that names that
// sentinel as the primary's — the policy the chain was dealt under —, or, of
// the chain of a turn, under which the turn stood (KeepPolicy). It returns the
// policy.
func (c *ChainCopy) AdoptPolicy(sentinelID string, raw []byte, operator crypto.SuitePublicKey, kid string, below uint64) (Policy, error) {
	p, err := Parse(raw, operator, kid)
	if err != nil {
		return Policy{}, fmt.Errorf("failover: a policy given of the chain of %s: %w", sentinelID, err)
	}
	if p.Serial >= below {
		return Policy{}, fmt.Errorf("failover: a policy given of the chain of %s is serial %d, not one before serial %d", sentinelID, p.Serial, below)
	}
	if _, sid := p.Sentinel(); !p.NamesFleet() && sid != sentinelID {
		return Policy{}, fmt.Errorf("failover: a policy given of the chain of %s names %s as the primary's sentinel", sentinelID, sid)
	}
	return p, c.KeepPolicy(sentinelID, p)
}

// of is what the records and the heartbeats of a chain of the copy, by its
// name, are held to under a policy that sealed it: the key of the sentinel,
// and, for the chain of a turn, the turn each names.
func (p Policy) of(name string) (crypto.SuitePublicKey, *sentinel.RingChain, error) {
	sid, _, turn, ring := ringChain(name)
	if !ring {
		pub, _ := p.Sentinel()
		return pub, nil, nil
	}
	pin, err := p.sentinelOf(p.serverOf(sid))
	if err != nil {
		return crypto.SuitePublicKey{}, nil, err
	}
	chain := p.RingChain(turn)
	return pin.Key, &chain, nil
}

// AdoptRecord takes into the copy of a sentinel's chain a seal record
// another holder of a copy gave of it, by its name: under the sentinel's
// key pub — the key the policy the chain was dealt under names —, of the
// generation its name says, and, of the chain of a turn, of that turn
// (Policy.of): the sentinel of a server seals under one key in every turn the
// server is the primary of. A record the copy holds already is the one that
// held when it was taken (sentinel.AdoptPublicFile).
func (c *ChainCopy) AdoptRecord(sentinelID, name string, raw []byte, pub crypto.SuitePublicKey, turn *sentinel.RingChain) error {
	m := recordFileRE.FindStringSubmatch(name)
	if m == nil {
		return fmt.Errorf("failover: %q names no seal record", name)
	}
	n, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil || name != sentinel.RecordName(n) {
		// The record of a generation has one name: the same number in
		// another spelling would be a second file of that generation in
		// the copy, and whoever reads the chain there would find it ended.
		return fmt.Errorf("failover: %q names no seal record", name)
	}
	rec, err := sentinel.ParseRecord(raw, pub)
	if err != nil {
		return fmt.Errorf("failover: %s given of the chain of %s: %w", name, sentinelID, err)
	}
	if rec.Generation != n {
		return fmt.Errorf("failover: %s given of the chain of %s is the record of generation %d", name, sentinelID, rec.Generation)
	}
	if turn != nil && !turn.Has(rec.Turn()) {
		return fmt.Errorf("failover: %s given of the chain of %s is no record of %s", name, sentinelID, turn)
	}
	dir, err := c.Outbox(sentinelID)
	if err != nil {
		return err
	}
	return sentinel.AdoptPublicFile(dir, name, raw)
}

// AdoptHeartbeat takes into the copy of a sentinel's chain a heartbeat
// another holder of a copy gave of the sentinel: under its key pub, of that
// turn where the chain is a turn's (Policy.of), and later than the one the copy
// holds (KeepHeartbeat).
func (c *ChainCopy) AdoptHeartbeat(sentinelID string, raw []byte, pub crypto.SuitePublicKey, turn *sentinel.RingChain) error {
	h, err := sentinel.ParseHeartbeat(raw, pub)
	if err != nil {
		return fmt.Errorf("failover: the heartbeat given of the chain of %s: %w", sentinelID, err)
	}
	if turn != nil && !turn.Has(h.Turn()) {
		return fmt.Errorf("failover: the heartbeat given of the chain of %s is none of %s", sentinelID, turn)
	}
	_, err = c.KeepHeartbeat(sentinelID, h, raw, pub, 0)
	return err
}
