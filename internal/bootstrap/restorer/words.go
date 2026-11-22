// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The sentinel's words, as a destination under custody names them (ADR
// 0042, decision 6). A custodian vouches for nothing sealed after the
// sentinel's last word, and its own copy of the outbox may be behind that
// word. This destination's copy holds a word too — its latest heartbeat,
// its report of a compromise — and it names what it holds in every
// handshake, under its TEE's quote. The custodian then takes the word
// named, and no other.

// keptWords is how many of the files it named, of each kind, a destination
// keeps: a heartbeat is written anew every few seconds, and a custodian's
// handshake and its reading of the word named in it are moments apart. A
// custodian that was told a digest is given the file of that digest for as
// long as it is among these, also when the copy has moved on.
const keptWords = 16

// word is a file of the copy that is a word of the sentinel's: its bytes,
// their SHA-256 in lower-case hex and, for a heartbeat, its sequence
// number.
type word struct {
	raw []byte
	sum string
	seq uint64
}

// words is what a destination has read of the sentinel's words and named.
type words struct {
	mu sync.Mutex
	// latest is, for each kind of word, the latest this destination has
	// read from its copy and held to the sentinel's key.
	latest map[string]word
	// named are the files it named, the last keptWords of each kind, the
	// oldest first.
	named map[string][]word
	// warned is the digest of the file of each name that was last found
	// not to be the sentinel's, so that it is said once.
	warned map[string]string
}

// Words returns the words of the sentinel's that this destination's copy
// of the outbox holds: its latest heartbeat and its report of a
// compromise, each by its file's name and the SHA-256 of the file's bytes
// — the word and its signatures together. It is what a destination under
// custody names in every handshake beside the key it is assembling.
//
// A file is named only when it is the sentinel's under sentinelKey, the
// key the operator's policy names: one that does not verify is no word of
// the sentinel's, and naming it would say nothing. Whether a word stands
// on the arming the policy names, and under the primary's chip, is for
// each custodian to hold it to, as it holds the words of its own copy.
//
// The heartbeat named is the latest this destination has read: once its
// copy has shown it a heartbeat, an earlier one put back in the copy, or a
// file that is not the sentinel's, does not take its place for as long as
// this process runs. What it has read is not kept across a restart: it
// then names what its copy holds.
func (r *Restorer) Words(sentinelKey crypto.SuitePublicKey) ([]kms.OutboxWord, error) {
	s := &r.said
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.latest == nil {
		s.latest, s.named, s.warned = map[string]word{}, map[string][]word{}, map[string]string{}
	}
	var out []kms.OutboxWord
	for _, name := range []string{sentinel.HeartbeatFile, sentinel.CompromiseFile} {
		raw, err := sentinel.ReadPublicFile(r.cfg.BundleDir, name)
		switch {
		case errors.Is(err, sentinel.ErrAbsent):
		case err != nil:
			return nil, fmt.Errorf("restorer: %w", err)
		default:
			w := word{raw: raw, sum: sha256Hex(raw)}
			var notTheSentinels error
			if name == sentinel.HeartbeatFile {
				h, err := sentinel.ParseHeartbeat(raw, sentinelKey)
				w.seq, notTheSentinels = h.Seq, err
			} else {
				_, notTheSentinels = sentinel.ParseCompromise(raw, sentinelKey)
			}
			have, held := s.latest[name]
			switch {
			case notTheSentinels != nil:
				if s.warned[name] != w.sum {
					s.warned[name] = w.sum
					r.log.Warn("a file of this destination's copy of the outbox is not a word of the sentinel's; it is not named to the custodians",
						slog.String("file", name), slog.String("err", notTheSentinels.Error()))
				}
			case !held || name != sentinel.HeartbeatFile || w.seq > have.seq:
				s.latest[name] = w
			}
		}
		w, ok := s.latest[name]
		if !ok {
			continue
		}
		out = append(out, kms.OutboxWord{Name: name, SHA256: w.sum})
		if kept := s.named[name]; len(kept) == 0 || kept[len(kept)-1].sum != w.sum {
			kept = append(kept, w)
			if len(kept) > keptWords {
				kept = kept[len(kept)-keptWords:]
			}
			s.named[name] = kept
		}
	}
	return out, nil
}

// NamedWord returns the file of that name and digest when it is one of
// the words this destination named and still keeps.
func (r *Restorer) NamedWord(name, sum string) ([]byte, bool) {
	s := &r.said
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.named[name] {
		if w.sum == sum {
			return w.raw, true
		}
	}
	return nil, false
}

// sha256Hex is the SHA-256 of raw in lower-case hex.
func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Lineage is the lineage of the set of custodians in force under the policy
// of that serial, as this destination's copy of the outbox keeps it beside
// the sentinel's records (ADR 0042, decision 9): unverified — the receiver
// holds it to the policy before it hears the set it shows —, nil when the
// copy keeps none.
func (r *Restorer) Lineage(policySerial uint64) ([]byte, error) {
	return sentinel.ReadLineage(r.cfg.BundleDir, policySerial)
}

// KeepLineage writes a lineage into this destination's copy of the outbox,
// where Lineage reads it: the lineage a custodian carried in its handshake,
// which the receiver has held to the policy and found to carry the one it
// held further (ADR 0042, decision 9). Kept before its set is heard, it is
// heard still when this destination is started again. An older lineage
// copied over it later from the primary's outbox is not taken: a lineage
// is taken only when it carries the one held further.
func (r *Restorer) KeepLineage(policySerial uint64, raw []byte) error {
	return sentinel.WriteLineage(r.cfg.BundleDir, policySerial, raw)
}
