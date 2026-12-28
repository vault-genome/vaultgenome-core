// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sharekeys_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

var errStopped = errors.New("the machine stopped here")

// stopAt runs act with every destruction in it stopped at its n-th step,
// counted from 0 across them all — with n < 0, not stopped —, and returns
// the steps it saw.
func stopAt(t *testing.T, n int, act func()) []string {
	var steps []string
	sharekeys.SetWipeStep(t, func(path, step string) error {
		steps = append(steps, filepath.Base(path)+" "+step)
		if len(steps)-1 == n {
			return errStopped
		}
		return nil
	})
	act()
	sharekeys.SetWipeStep(t, nil)
	return steps
}

// The re-dealing in which the machine of the reserve takes the place of
// custodian 1, and custodians 2 and 3 deal.
var redealing = statement.Redealing{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Rank: 1,
	From: []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}},
	To:   []statement.Seat{{Place: 1, ID: "reserve-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}}

// A machine as kept keeps what it holds of its re-dealings: a directory of
// its own, the chip its secrets are sealed to.
type machine struct {
	t       *testing.T
	dir     string
	sealing sharekeys.Sealing
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	c, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &machine{t: t, dir: filepath.Join(t.TempDir(), "re-dealings"), sealing: sharekeys.Sealing{Sealer: c, Provider: tee.ProviderSimulated, Measurement: c.Measurement()}}
}

// start is the machine started: the store opened, and the re-dealing.
func (m *machine) start() (*kept.Redealing, error) {
	s, err := kept.Open(m.dir, m.sealing)
	if err != nil {
		return nil, err
	}
	return s.Of(redealing)
}

func (m *machine) must(err error) {
	m.t.Helper()
	if err != nil {
		m.t.Fatal(err)
	}
}

// A generation's key in shares, two of three, and what custodian 2 deals
// of its own share; the dealing that names it.
type generation struct {
	kid    string
	old    keyshare.Commitments
	shares []keyshare.Share
	subs   []keyshare.SubShare
	fresh  [][]byte
}

func newGeneration(t *testing.T, n uint64) generation {
	t.Helper()
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		t.Fatal(err)
	}
	payload := sha256.Sum256(dek)
	g := generation{kid: bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), n, dek)}
	var err error
	if g.shares, g.old, err = keyshare.Split(dek, 2, 3, rand.Reader); err != nil {
		t.Fatal(err)
	}
	var dealt keyshare.Dealing
	if g.subs, dealt, err = keyshare.Deal(g.shares[1], g.old, 2, []uint32{1, 2, 3}, rand.Reader); err != nil {
		t.Fatal(err)
	}
	g.fresh = dealt.Fresh
	return g
}

func dealingOf(t *testing.T, g generation) []byte {
	t.Helper()
	d := statement.Dealing{Head: statement.Head{Schema: statement.DealingSchema, PolicySerial: redealing.PolicySerial, PolicySHA256: redealing.PolicySHA256,
		From: "custodian-2", SigningKey: strings.Repeat("5c", 32), Place: 2, At: time.Date(2026, 11, 20, 18, 0, 0, 0, time.UTC)},
		Redealing: redealing, Generations: []statement.GenerationDealing{{KeyID: g.kid, Sharing: g.old.ID(), Fresh: g.fresh}}}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// secretOf is a run of the sealed secret in a file of kept's, as the file
// holds it.
func secretOf(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Sealed string `json:"sealed"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Sealed) < 64 {
		t.Fatalf("%s holds no sealed secret: %v", filepath.Base(path), err)
	}
	mid := len(f.Sealed) / 2
	return []byte(f.Sealed[mid-24 : mid+24])
}

// left names the files of dir that hold secret, and the files moved there
// to be destroyed.
func left(t *testing.T, dir string, secret []byte) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, secret) || strings.HasSuffix(e.Name(), ".wipe") {
			out = append(out, e.Name())
		}
	}
	return out
}

// What a machine destroys of a re-dealing — a key it offered, for an
// opening or for a generation, the sub-shares it dealt itself, a share of
// a new sharing — and was stopped at any step of destroying: started
// again, it opens the re-dealing, and what was destroyed is destroyed —
// none of it opens, none of it is left in any file (finding A2-6: a
// destruction stopped between the overwrite and the unlink left a file of
// zeros under the key's name, and the re-dealing did not open at any start
// after). The steps are those a destruction that is not stopped takes.
func TestKept_ADestructionStoppedAtAnyStepIsFinished(t *testing.T) {
	at := time.Date(2026, 11, 20, 18, 0, 0, 0, time.UTC)
	suite := kms.PolicyForThisProcess().Writes()
	// What is destroyed: the file of the secret in the re-dealing's
	// directory, its destruction, and what says whether anything of it
	// still opens — nil when nothing does.
	type destruction struct {
		file    string
		destroy func(*kept.Redealing) error
		gone    func(*kept.Redealing) error
	}
	for name, setUp := range map[string]func(m *machine, k *kept.Redealing) destruction{
		"a key offered a dealer for its opening": func(m *machine, k *kept.Redealing) destruction {
			pub, err := k.Offer(2, "", suite)
			m.must(err)
			tag := escrow.KeyTag(pub)
			return destruction{"offer-002.json",
				func(k *kept.Redealing) error { return k.Spend(2, tag, kept.WhyJoined, at) },
				func(k *kept.Redealing) error {
					if _, err := k.Offered(2, "", tag); !errors.Is(err, kept.ErrSpent) {
						return fmt.Errorf("the key is not said spent: %v", err)
					}
					if offers, err := k.LiveOffers(); err != nil || len(offers) > 0 {
						return fmt.Errorf("the live offers: %+v, %v", offers, err)
					}
					return nil
				}}
		},
		// A key for each envelope (finding A1-5): a generation's key has a
		// file of its own.
		"a key offered a dealer for a generation": func(m *machine, k *kept.Redealing) destruction {
			g := newGeneration(t, 6)
			pub, err := k.Offer(2, g.kid, suite)
			m.must(err)
			tag := escrow.KeyTag(pub)
			return destruction{"offer-002-" + g.kid + ".json",
				func(k *kept.Redealing) error { return k.Spend(2, tag, kept.WhyJoined, at) },
				func(k *kept.Redealing) error {
					if _, err := k.Offered(2, g.kid, tag); !errors.Is(err, kept.ErrSpent) {
						return fmt.Errorf("the key is not said spent: %v", err)
					}
					if offers, err := k.LiveOffers(); err != nil || len(offers) > 0 {
						return fmt.Errorf("the live offers: %+v, %v", offers, err)
					}
					return nil
				}}
		},
		"the sub-shares a dealer dealt itself": func(m *machine, k *kept.Redealing) destruction {
			g := newGeneration(t, 5)
			digest, err := k.Deal(dealingOf(t, g), map[string]keyshare.SubShare{g.kid: g.subs[1]})
			m.must(err)
			return destruction{"own-" + digest + ".json",
				func(k *kept.Redealing) error { return k.DropOwn(digest) },
				func(k *kept.Redealing) error {
					if _, err := k.Own(digest); !errors.Is(err, kept.ErrNoShare) {
						return fmt.Errorf("they are not said gone: %v", err)
					}
					return nil
				}}
		},
		"a share of a new sharing": func(m *machine, k *kept.Redealing) destruction {
			g := newGeneration(t, 4)
			m.must(k.PutShare(g.kid, g.shares[1], g.old))
			held, err := k.Shares()
			m.must(err)
			if len(held) != 1 {
				t.Fatalf("shares kept: %+v", held)
			}
			var file string
			entries, err := os.ReadDir(filepath.Join(m.dir, redealing.ID()))
			m.must(err)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "share-") {
					file = e.Name()
				}
			}
			return destruction{file,
				func(k *kept.Redealing) error { return k.DestroyShare(g.kid, at) },
				func(k *kept.Redealing) error {
					if _, _, err := k.Share(g.kid); !errors.Is(err, kept.ErrShareDestroyed) {
						return fmt.Errorf("it is not said destroyed: %v", err)
					}
					return nil
				}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			k, err := m.start()
			m.must(err)
			d := setUp(m, k)
			steps := stopAt(t, -1, func() { m.must(d.destroy(k)) })
			if len(steps) == 0 {
				t.Fatal("a destruction that took no step")
			}
			t.Logf("the steps of a destruction: %q", steps)
			for n, step := range steps {
				m := newMachine(t)
				k, err := m.start()
				m.must(err)
				d := setUp(m, k)
				dir := filepath.Join(m.dir, redealing.ID())
				secret := secretOf(t, filepath.Join(dir, d.file))
				stopAt(t, n, func() {
					if err := d.destroy(k); !errors.Is(err, errStopped) {
						t.Fatalf("stopped at %s: %v", step, err)
					}
				})
				again, err := m.start()
				if err != nil {
					t.Fatalf("stopped at %s, the re-dealing does not open at the next start: %v", step, err)
				}
				if err := d.gone(again); err != nil {
					t.Fatalf("stopped at %s, after the next start: %v", step, err)
				}
				if names := left(t, dir, secret); len(names) > 0 {
					t.Fatalf("stopped at %s: after the next start, left in %v", step, names)
				}
			}
		})
	}
}
