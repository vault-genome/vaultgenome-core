// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// standbysChain is the ID of a sentinel that is not the quorum's: the
// standby's own, which goes on with a chain after a failover, or the
// sentinel of a chain before the policy.
const standbysChain = "sentinel-5c5c5c5c5c5c5c5c"

// chainCount is a custodian whose primary has sealed four generations, the
// standby silent: the policy keeps two, so generation 1 is past its count
// once the standby says that it holds generation 3 whole.
type chainCount struct {
	*replacing
	gens []sentinel.SealRecord
}

func newChainCount(t *testing.T) *chainCount {
	t.Helper()
	c := &chainCount{replacing: newReplacing(t)}
	// The sentinel seals generation 0 once it holds every custodian's word
	// (CustodyConfig.WordsBeforeFirstSeal), so that each share of every
	// generation goes to a key a custodian's word offered and none to an
	// escrow key of the policy: the tests of the count hold the keys of the
	// primary's generations apart from the escrow keys of the policy. Sealed
	// at once, generation 0 went to an escrow key of the policy whenever the
	// sentinel sealed it before that custodian's word came in — once on
	// GitHub's runner under the race detector, once in 40 runs here with
	// every core loaded.
	c.dealing = func(cc *sentinel.CustodyConfig) { cc.WordsBeforeFirstSeal = len(cc.Custodians) }
	c.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := c.sentinel(t.Context())
	t.Cleanup(func() { _ = results })
	for i, content := range []string{"weights v1", "weights v2", "weights v3", "weights v4"} {
		c.gens = append(c.gens, c.next(c.ks, i+1, content))
		tend(t, c.ks...)
	}
	return c
}

// another is a genome key of generation n that is no key of the primary's
// chain: the key of that generation in another chain.
func (c *chainCount) another(n uint64) string {
	c.t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	must(c.t, err)
	keyID := bundle.NewKeyID("sha256:"+strings.Repeat("5c", 32), n, dek)
	if got, ok := bundle.GenerationOf(keyID); !ok || got != n || keyID == c.gens[n].KeyID {
		c.t.Fatalf("the other chain's generation %d is %s; the primary's %s", n, keyID, c.gens[n].KeyID)
	}
	return keyID
}

// keeps says whether custodian two's store of re-dealings has its share of
// that genome key.
func (c *chainCount) keeps(keyID string) bool {
	_, ok := c.kept[[2]string{aRedealing, keyID}]
	return ok
}

// acceptedOf puts on custodian two's log its record that it accepted a
// share of a generation in a re-dealing, as a member's record of it is
// (replace.Member), naming that chain for the generation.
func (c *chainCount) acceptedOf(keyID, chain string) {
	c.t.Helper()
	n, _ := bundle.GenerationOf(keyID)
	payload, err := json.Marshal(replace.RedealtPayload{PolicySerial: c.pol.Serial, PolicySHA256: hex.EncodeToString(c.pol.Digest()), Index: 2, Redealing: aRedealing,
		Act: replace.ActAccepted, Acceptance: strings.Repeat("ac", 32), Says: strings.Repeat("ef", 32), Dealings: []statement.DealingRef{},
		Generations: []replace.RedealtGeneration{{Generation: n, KeyID: keyID, Sentinel: chain, Sharing: strings.Repeat("9d", 32), NewSharing: strings.Repeat("9e", 32)}},
		AcceptedAt:  time.Now().UTC()})
	must(c.t, err)
	_, err = c.custodians[1].audit.Emit(audit_event.KindKeySharesRedealt, payload, "", "", "")
	must(c.t, err)
}

// counts has custodian two's keeper, made by start, count on the standby's
// word that it holds generation 3 whole — twice, and once more by a keeper
// started again —, and returns the genome keys of the shares it destroyed,
// sorted.
func (c *chainCount) counts(start func() *Keeper) []string {
	c.t.Helper()
	c.holder.set(func(h *holder) { h.fail = nil })
	k := start()
	tend(c.t, k)
	k.nextAsk = time.Time{}
	tend(c.t, k)
	tend(c.t, start())
	var gone []string
	for _, u := range unkept(c.t, c.custodians[1]) {
		if u.Standby == nil || u.Standby.Generation != c.gens[3].Generation {
			c.t.Fatalf("a share went on %+v", u.Standby)
		}
		gone = append(gone, string(u.KeyID))
	}
	slices.Sort(gone)
	return gone
}

// After this policy's failover the standby goes on with a chain of its own
// (ADR 0041), which begins at the generation after the one it restored: a
// number the primary's chain may have reached before it was closed. When
// the custodian's set is dealt anew, the generations of both chains are
// dealt in one re-dealing, and the custodian's records of it put the new
// shares of both in force (ADR 0042, decisions 8 and 11).
//
// The keeper of the closed chain counts the generations of that chain: the
// standby's word that it holds a generation of the primary's whole says
// nothing of a generation of the chain it continues, whatever its number.
// The share a re-dealing made of such a generation is not this keeper's to
// destroy — nor the keeper's of the chain while it is open, on a machine
// that has not followed the failover yet.
func TestKeeper_TheCountOfAChainIsOfItsOwnGenerations(t *testing.T) {
	for name, start := range map[string]func(c *chainCount) *Keeper{
		"closed": func(c *chainCount) *Keeper { return c.closedOf(2, c.clock, c.kept) },
		"open":   func(c *chainCount) *Keeper { return c.keeperOf(2, c.clock, c.kept) },
	} {
		t.Run(name, func(t *testing.T) {
			c := newChainCount(t)
			c2, gen1 := c.custodians[1], c.gens[1]
			// The standby restored generation 0, the newest it held whole
			// then, and its own sentinel sealed generation 1 of the chain it
			// continues. A re-dealing put this custodian's new shares of both
			// generations 1 in force, each on its record with its chain.
			continued := c.another(1)
			c.inForceOf(c2, 2, aRedealing, 1, continued, standbysChain, strings.Repeat("9d", 32), c.kept, time.Now().UTC())
			c.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), c.kept)

			gone := c.counts(func() *Keeper { return start(c) })
			if len(gone) != 1 || gone[0] != gen1.KeyID || c.keeps(gen1.KeyID) {
				t.Fatalf("the primary's generation 1, past the policy's count: its share kept %v; destroyed %v", c.keeps(gen1.KeyID), gone)
			}
			if !c.keeps(continued) {
				t.Fatal("the share a re-dealing made of generation 1 of the chain the standby continues went on the standby's word of the primary's chain")
			}
		})
	}
}

// Which chain a generation is of, the custodian's own log says, and the
// count is of no generation it says nothing of: not by the number in its
// key, which is one in every chain. Nor is it of one that two records of the
// log give to two sentinels. Such a share stays.
func TestKeeper_TheCountIsOfNoGenerationItsLogGivesNoChain(t *testing.T) {
	c := newChainCount(t)
	c2, gen1 := c.custodians[1], c.gens[1]
	_, sid := c.pol.Sentinel()
	at := time.Now().UTC()
	unnamed, later := c.another(1), c.another(1)
	c.inForceOf(c2, 2, aRedealing, 1, unnamed, "", strings.Repeat("9d", 32), c.kept, at)
	// A record that names none says nothing: the next that names the chain
	// of that generation says it.
	c.inForceOf(c2, 2, aRedealing, 1, later, "", strings.Repeat("9d", 32), c.kept, at)
	c.inForceOf(c2, 2, aRedealing, 1, later, sid, strings.Repeat("9d", 32), c.kept, at)
	// Two sentinels for one generation, in either order.
	torn, tornToo := c.another(1), c.another(1)
	c.inForceOf(c2, 2, aRedealing, 1, torn, sid, strings.Repeat("9e", 32), c.kept, at)
	c.inForceOf(c2, 2, aRedealing, 1, torn, standbysChain, strings.Repeat("9e", 32), c.kept, at)
	c.inForceOf(c2, 2, aRedealing, 1, tornToo, standbysChain, strings.Repeat("9e", 32), c.kept, at)
	c.inForceOf(c2, 2, aRedealing, 1, tornToo, sid, strings.Repeat("9e", 32), c.kept, at)
	// And once it has two, a third record that names one of them again
	// settles nothing.
	c.inForceOf(c2, 2, aRedealing, 1, torn, sid, strings.Repeat("9e", 32), c.kept, at)
	c.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), c.kept)

	k := c.closedOf(2, c.clock, c.kept)
	if got := []replace.Chain{k.ChainOf(gen1.KeyID), k.ChainOf(later), k.ChainOf(unnamed), k.ChainOf(torn), k.ChainOf(tornToo)}; !slices.Equal(got, []replace.Chain{{Sentinel: sid}, {Sentinel: sid}, {}, {}, {}}) {
		t.Fatalf("the chains its log names: %+v", got)
	}
	gone := c.counts(func() *Keeper { return c.closedOf(2, c.clock, c.kept) })
	want := []string{gen1.KeyID, later}
	slices.Sort(want)
	if !slices.Equal(gone, want) {
		t.Fatalf("destroyed %v; the generations of its chain past the count are %v", gone, want)
	}
	if !c.keeps(unnamed) || !c.keeps(torn) || !c.keeps(tornToo) {
		t.Fatalf("a share of a generation the log gives no chain kept %v; of one it gives two %v %v", c.keeps(unnamed), c.keeps(torn), c.keeps(tornToo))
	}
}

// chainsNamed gives a keeper the chains before its own (KeeperConfig.Earlier).
func chainsNamed(chains ...string) func() []string { return func() []string { return chains } }

// The chains before the keeper's policy end where its own begins, and it
// counts their generations with its own (ADR 0042, decision 11): a share of
// a generation of such a chain goes on the count; one of a chain the keeper
// was not given goes on none.
func TestKeeper_TheCountIsOfTheChainsBeforeItsPolicy(t *testing.T) {
	for name, earlier := range map[string]func() []string{"given": chainsNamed(standbysChain), "not given": nil} {
		t.Run(name, func(t *testing.T) {
			c := newChainCount(t)
			c2 := c.custodians[1]
			before := c.another(1)
			c.inForceOf(c2, 2, aRedealing, 1, before, standbysChain, strings.Repeat("9d", 32), c.kept, time.Now().UTC())
			gone := c.counts(func() *Keeper {
				cfg := c.keeperConfig(2, c.clock)
				cfg.Redealt, cfg.Earlier = c.kept, earlier
				k, err := NewKeeper(cfg)
				must(t, err)
				return k
			})
			if counted := earlier != nil; (len(gone) == 1) != counted || c.keeps(before) == counted {
				t.Fatalf("a share of generation 1 of a chain before the policy: destroyed %v, kept %v", gone, c.keeps(before))
			}
		})
	}
}

// A share the custodian took names the chain of its generation on its
// record, and the keeper knows it from then on: at once, and started again.
// So a share it keeps of a re-dealing that never put it in force — which is
// on no record of a re-dealing in force — is counted by the generation's
// own record; and one of a generation its log has nothing of is not.
func TestKeeper_AShareItTookSaysWhichChainItsGenerationIsOf(t *testing.T) {
	c := newChainCount(t)
	gen1 := c.gens[1]
	_, sid := c.pol.Sentinel()
	if got := c.ks[1].ChainOf(gen1.KeyID); got != (replace.Chain{Sentinel: sid}) {
		t.Fatalf("the keeper that took the share of generation 1 has it of the chain %+v", got)
	}
	// Shares kept of a re-dealing that never came in force: in the store,
	// and on no record of the log that a re-dealing put them in force. One
	// is of the generation it took a share of; one of a generation it came
	// to hold by the re-dealing, whose chain its record that it accepted
	// the share names; one of a generation its log has nothing of; and one
	// its record of acceptance has of the chain the standby continues.
	accepted, other, continued := c.another(1), c.another(1), c.another(1)
	for _, keyID := range []string{gen1.KeyID, accepted, other, continued} {
		madeIn(t, c.kept, aRedealing, keyID, 2)
	}
	c.acceptedOf(accepted, sid)
	c.acceptedOf(continued, standbysChain)
	gone := c.counts(func() *Keeper {
		k := c.closedOf(2, c.clock, c.kept)
		if got := []replace.Chain{k.ChainOf(gen1.KeyID), k.ChainOf(accepted), k.ChainOf(other), k.ChainOf(continued)}; !slices.Equal(got, []replace.Chain{{Sentinel: sid}, {Sentinel: sid}, {}, {Sentinel: standbysChain}}) {
			t.Fatalf("started again, the chains its log names: %+v", got)
		}
		return k
	})
	want := []string{gen1.KeyID, accepted}
	slices.Sort(want)
	if !slices.Equal(gone, want) || !c.keeps(other) || !c.keeps(continued) {
		t.Fatalf("destroyed %v, want %v; the share of a generation its log has nothing of kept %v, of one of the chain the standby continues %v", gone, want, c.keeps(other), c.keeps(continued))
	}
}
