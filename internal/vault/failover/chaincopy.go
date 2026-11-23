// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/json"
	"errors"
	"fmt"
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
}

// sentinelIDRE is what names a sentinel's chain in the copy: a key ID as
// the sentinel's key is named (the policy's sentinel ID).
var sentinelIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)

// policyFileRE names a policy kept with a chain: its serial.
var policyFileRE = regexp.MustCompile(`^policy-([0-9]{1,20})\.json$`)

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
		return fmt.Errorf("failover: %s is open to other users (mode %04o); chmod 700 it", dir, perm)
	}
	return nil
}

// Outbox is the copy of the chain of that sentinel: a directory laid out as
// the sentinel's outbox is, which the readers of the sentinel's records read
// as one.
func (c *ChainCopy) Outbox(sentinelID string) (string, error) {
	if !sentinelIDRE.MatchString(sentinelID) {
		return "", fmt.Errorf("failover: %q names no sentinel's chain", sentinelID)
	}
	dir := filepath.Join(c.dir, sentinelID)
	if err := privateDir(dir); err != nil {
		return "", err
	}
	return dir, nil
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
			return fmt.Errorf("failover: the policy serial %d kept with the chain of %s: %w", p.Serial, sentinelID, derr)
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
// under the operator's key: none when the copy keeps no such policy.
func (c *ChainCopy) Before(sentinelID string, serial uint64, operator crypto.SuitePublicKey, kid string) (Policy, bool, error) {
	dir, err := c.Outbox(sentinelID)
	if err != nil {
		return Policy{}, false, err
	}
	entries, err := os.ReadDir(dir)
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
		if _, sid := p.Sentinel(); sid != sentinelID {
			continue
		}
		best, found = p, true
	}
	return best, found, nil
}
