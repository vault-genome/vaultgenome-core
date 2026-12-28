// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// Re-dealings of the test, by the IDs a lineage names them by.
var (
	firstReplacement  = strings.Repeat("1", 64)
	secondReplacement = strings.Repeat("2", 64)
)

// lineageFixture is a destination under custody that follows the set in
// force: its copy of the outbox keeps what the test puts there, and the
// lineages it holds to the policy are those the test names, by their
// bytes. The first machine of the policy's reserve signs under
// "reserve-1".
type lineageFixture struct {
	*custodyFixture
	reserve *kms.Coordinator
	mu      sync.Mutex
	kept    []byte
	readErr error
	sets    map[string]InForce
	// held counts the lineages held to the policy. A lineage whose bytes
	// wait names a channel is held only once that channel is closed, and
	// waiting counts those being held.
	held    int
	wait    map[string]chan struct{}
	waiting int
	// keepErr, when set, is why a lineage a custodian carried cannot be
	// kept; keptWhile is, for each that was, the set in force the
	// destination named at that moment (CustodyView.InForce).
	keepErr   error
	keptWhile []string
	// dropAfter, when set, is how many reads more find the lineage kept:
	// the copy keeps none after them — a copy that drops its lineage
	// between two reads.
	dropAfter int
}

func (l *lineageFixture) lineage() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	raw := l.kept
	if l.dropAfter > 0 {
		if l.dropAfter--; l.dropAfter == 0 {
			l.kept = nil
		}
	}
	return raw, l.readErr
}

func (l *lineageFixture) setOf(raw []byte) (InForce, error) {
	l.mu.Lock()
	l.held++
	in, ok := l.sets[string(raw)]
	gate := l.wait[string(raw)]
	if gate != nil {
		l.waiting++
	}
	l.mu.Unlock()
	if gate != nil {
		<-gate
	}
	if !ok {
		return InForce{}, errors.New("the lineage does not hold")
	}
	return in, nil
}

// heldSoFar is how many lineages were held to the policy.
func (l *lineageFixture) heldSoFar() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held
}

func (l *lineageFixture) keep(raw []byte, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.kept, l.readErr = raw, err
}

// keepBrought is where the destination keeps a lineage a custodian carried
// (Custody.KeepLineage): the copy of the outbox, which lineage reads.
func (l *lineageFixture) keepBrought(raw []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keepErr != nil {
		return l.keepErr
	}
	v, _ := l.receiver.CustodyView()
	l.kept, l.readErr, l.keptWhile = raw, nil, append(l.keptWhile, v.InForce)
	return nil
}

func makeLineageFixture(t *testing.T, tune ...func(*Config)) *lineageFixture {
	t.Helper()
	l := &lineageFixture{sets: map[string]InForce{}}
	l.custodyFixture = makeCustodyFixture(t, append([]func(*Config){func(c *Config) {
		_, err := c.SourceAuthorityKeys.(*keys.InMemoryStore).GenerateSigning("reserve-1", keys.PurposeSigningAuthority)
		require.NoError(t, err)
		c.Custody.Lineage, c.Custody.SetOf, c.Custody.KeepLineage = l.lineage, l.setOf, l.keepBrought
	}}, tune...)...)
	l.reserve = l.coordinatorOf(t, "reserve-1")
	// The first replacement: custodian three is lost, and the first machine
	// of the reserve takes place three.
	l.sets["one"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, "reserve-1": 3}, Redealings: []string{firstReplacement}}
	return l
}

// Why the lineage the destination's own copy keeps is not taken stands whole in
// its log, and in the custody view without where the copy is. Each question of
// a custodian comes by it: the log is told once for each reason it has, and once
// that it is over. The view says it for as long as it is so.
func TestCustody_WhyTheCopysLineageIsNotTakenIsInTheDestinationsLog(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	l := makeLineageFixture(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
	g := dealGenomeKey(t, 3)
	asked := func(times int) {
		t.Helper()
		for range times {
			_, err := l.releaseByReserve(g)
			require.Error(t, err)
		}
	}
	const line = `level=WARN msg="crosscloud: the lineage this destination's copy of the outbox keeps is not taken" err=`
	asked(2)
	require.Empty(t, log.String(), "it keeps none: that is no fault")

	l.keep(nil, fmt.Errorf("read it: %w", closedFile))
	asked(5)
	const closed = "the lineage this destination's copy of the outbox keeps is not taken: read it: open lineage.json: permission denied"
	require.Equal(t, closed, l.view(t).LineageRefused)
	require.Equal(t, 1, strings.Count(log.String(), line), log.String())
	require.Contains(t, log.String(), line+`"read it: open /var/lib/vault/copy/lineage.json: permission denied"`)
	l.clock.Step(stdtime.Hour)
	asked(5)
	require.Equal(t, 1, strings.Count(log.String(), line), log.String())
	l.keep([]byte("junk"), nil)
	asked(2)
	require.Equal(t, 2, strings.Count(log.String(), line), "another reason: %s", log.String())
	require.Contains(t, l.view(t).LineageRefused, "the lineage does not hold")

	l.clock.Step(stdtime.Hour)
	l.keep([]byte{}, nil) // the file is there, and there is nothing in it
	asked(2)
	require.Contains(t, l.view(t).LineageRefused, "the lineage does not hold")

	// It is over: the copy keeps none, or one that is taken, or the one that is
	// held, or other bytes of it.
	const over = `level=INFO msg="crosscloud: nothing stands in the way of the lineage this destination's copy of the outbox keeps any more"`
	l.keep(nil, nil)
	asked(2)
	require.Empty(t, l.view(t).LineageRefused)
	require.Equal(t, 1, strings.Count(log.String(), over), log.String())
	l.sets["one again"] = l.sets["one"]
	for i, kept := range []string{"one", "one", "one again", "one again"} {
		log.Reset()
		l.clock.Step(stdtime.Hour)
		l.keep(nil, fmt.Errorf("read it: %w", closedFile))
		if i == 0 { // no machine of the reserve is heard before a lineage is taken
			asked(1)
		} else {
			_, err := l.releaseByReserve(dealGenomeKey(t, uint64(10+i)))
			require.NoError(t, err)
		}
		require.Equal(t, closed, l.view(t).LineageRefused)
		l.keep([]byte(kept), nil)
		for j := range 2 {
			_, err := l.releaseByReserve(dealGenomeKey(t, uint64(20+10*i+j)))
			require.NoError(t, err)
		}
		require.Empty(t, l.view(t).LineageRefused, "%d: %s", i, kept)
		require.Equal(t, 1, strings.Count(log.String(), over), "%d: %s: %s", i, kept, log.String())
	}

	// One that goes another way is refused for as long as the copy keeps it,
	// though it is held to the policy once; and again after a while in which the
	// copy did not read.
	l.sets["another"] = InForce{Custodians: l.sets["one"].Custodians, Redealings: []string{secondReplacement}}
	for i := range 2 {
		log.Reset()
		l.clock.Step(stdtime.Hour)
		held := l.heldSoFar()
		l.keep([]byte("another"), nil)
		for j := range 3 {
			_, err := l.releaseByReserve(dealGenomeKey(t, uint64(60+10*i+j)))
			require.NoError(t, err)
			require.Contains(t, l.view(t).LineageRefused, "it does not carry further the lineage of the set this destination holds in force")
		}
		require.Equal(t, 1, strings.Count(log.String(), line+`"it does not carry further`), log.String())
		require.Equal(t, held+1-i, l.heldSoFar())
		require.NotContains(t, log.String(), over)
		l.keep(nil, fmt.Errorf("read it: %w", closedFile))
		_, err := l.releaseByReserve(dealGenomeKey(t, uint64(65+10*i)))
		require.NoError(t, err)
		require.Equal(t, closed, l.view(t).LineageRefused)
	}

	// After it other bytes of the lineage held are no fault, as often as they are
	// read; nor is the lineage held, which is not held to the policy again.
	for i, kept := range []string{"one again", "one"} {
		l.clock.Step(stdtime.Hour)
		held := l.heldSoFar()
		l.keep([]byte(kept), nil)
		for j := range 3 {
			_, err := l.releaseByReserve(dealGenomeKey(t, uint64(80+10*i+j)))
			require.NoError(t, err)
			require.Empty(t, l.view(t).LineageRefused, kept)
		}
		require.Equal(t, held+1-i, l.heldSoFar(), kept)
	}
}

// Why a lineage that a machine carried is not taken stands in the custody view
// until that machine carries one that has nothing to take, or one is taken; that
// of the copy stands before it.
func TestCustody_ACarriedLineageIsRefusedForAsLongAsItIsCarried(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	const carried = "the lineage a custodian carried in its handshake is not taken: "
	generation := uint64(3)
	carries := func(by *kms.Coordinator, index uint32, lineage string) {
		t.Helper()
		generation++
		l.clock.Step(stdtime.Hour) // what it released before is over
		_, err := releaseCarrying(by, index, []byte(lineage), dealGenomeKey(t, generation))
		require.NoError(t, err)
	}
	l.sets["policy"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, custodianKID(3): 3}}
	carries(l.coords[1], 1, "junk")
	require.Contains(t, l.view(t).LineageRefused, carried+"the lineage does not hold")
	carries(l.coords[2], 2, "policy")
	require.Contains(t, l.view(t).LineageRefused, carried+"the lineage does not hold", "another machine's says nothing of it")
	for range 2 { // the first is held to the policy, the second is known
		carries(l.coords[1], 1, "policy")
		require.Empty(t, l.view(t).LineageRefused)
		carries(l.coords[1], 1, "junk")
		require.Contains(t, l.view(t).LineageRefused, carried+"the lineage does not hold")
	}
	carries(l.coords[1], 1, "policy")
	require.Empty(t, l.view(t).LineageRefused)

	carries(l.coords[2], 2, "junk")
	l.keep(nil, fmt.Errorf("read it: %w", closedFile))
	carries(l.coords[1], 1, "policy")
	require.Contains(t, l.view(t).LineageRefused, "copy of the outbox keeps is not taken: read it: open lineage.json: permission denied")
	l.keep(nil, nil)
	carries(l.coords[1], 1, "policy")
	require.Contains(t, l.view(t).LineageRefused, carried+"the lineage does not hold", "custodian two's stands")
	l.keep([]byte("one"), nil)
	carries(l.coords[1], 1, "policy")
	require.Empty(t, l.view(t).LineageRefused, "one is taken")
}

// releaseByReserve has the first machine of the reserve release its share
// of place three of each key.
func (l *lineageFixture) releaseByReserve(gs ...genomeKey) (kms.CoordinationResult, error) {
	req := kms.CoordinationRequest{
		DecisionID: "dec-of-reserve-1", DestinationKind: tee.ProviderSimulated, DestinationEndpoint: "https://standby.test",
		OpenFor: func() stdtime.Duration { return 10 * stdtime.Minute },
	}
	for _, g := range gs {
		req.KeysToRelease = append(req.KeysToRelease, g.material(3))
	}
	return l.reserve.CoordinateRestore(context.Background(), req)
}

// The destination hears the set in force. Before a lineage is kept, the
// machine of the reserve is no custodian here. Once its copy of the outbox
// keeps the lineage of the first replacement, the machine that came in is
// the custodian of place three — its share is taken, and with custodian
// one's gives the key — and custodian three, which it replaced, is no
// custodian here any more.
func TestCustody_TheDestinationHearsTheSetInForce(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	g := dealGenomeKey(t, 3)
	_, err := l.releaseByReserve(g)
	require.ErrorContains(t, err, `signing key "reserve-1" is not a custodian's in this destination's failover policy: no machine of the set in force signs under it`)
	if _, _, ok := l.receiver.custodianKey("reserve-1"); ok {
		t.Fatal("a question of the machine of the reserve is taken before the lineage")
	}

	l.keep([]byte("one"), nil)
	// A question is held to the set in force as it stands: the first thing
	// that reads the lineage may be a question.
	if _, index, ok := l.receiver.custodianKey("reserve-1"); !ok || index != 3 {
		t.Fatalf("a question of the machine that came in, the first thing after the lineage: place %d, taken %v", index, ok)
	}
	_, err = l.releaseByReserve(g)
	require.NoError(t, err)
	v := l.view(t)
	require.Equal(t, firstReplacement, v.InForce)
	require.Empty(t, v.LineageRefused)
	require.Equal(t, []CustodianView{{1, "custodian-1"}, {2, "custodian-2"}, {3, "reserve-1"}}, v.Custodians)
	if _, index, ok := l.receiver.custodianKey("reserve-1"); !ok || index != 3 {
		t.Fatalf("a question of the machine that came in: place %d, taken %v", index, ok)
	}
	if _, _, ok := l.receiver.custodianKey(string(custodianKID(3))); ok {
		t.Fatal("a question of the custodian that was replaced is taken")
	}
	_, err = l.release(3, g)
	require.ErrorContains(t, err, `signing key "custodian-3" is not a custodian's in this destination's failover policy`)

	_, err = l.release(1, g)
	require.NoError(t, err)
	require.Equal(t, g.key, l.registered.key(g.kid))
	rel := l.deliveries.all()[0].Custody.Releases
	require.Equal(t, []uint32{1, 3}, []uint32{rel[0].Index, rel[1].Index})
	require.Equal(t, "reserve-1", rel[1].Custodian)
	// What the copy keeps has not changed since it was taken: it is not
	// held to the policy again.
	l.mu.Lock()
	held := l.held
	l.mu.Unlock()
	_, err = l.release(2, dealGenomeKey(t, 4))
	require.NoError(t, err)
	l.mu.Lock()
	require.Equal(t, held, l.held, "the same lineage is held to the policy once")
	l.mu.Unlock()
}

// A machine that is replaced has no share here once the set in force has
// changed: what it released of a key not yet assembled is dropped. The
// others' shares stay.
func TestCustody_TheSharesOfTheMachineThatWasReplacedAreDropped(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	g := dealGenomeKey(t, 3)
	// Custodians two and three release shares of two sharings of one key, one
	// each: no key yet.
	_, err := (&faulty{f: l.custodyFixture, index: 2}).send(t, craft{g: anotherSharing(t, g)})
	require.NoError(t, err)
	_, err = (&faulty{f: l.custodyFixture, index: 3}).send(t, craft{g: g})
	require.NoError(t, err)
	require.Len(t, l.view(t).Keys[0].Held, 2)

	// Custodian three is replaced: its share is dropped.
	l.keep([]byte("one"), nil)
	_, err = l.release(1, dealGenomeKey(t, 4))
	require.NoError(t, err)
	held := l.view(t).Keys[0].Held
	require.Len(t, held, 1, "custodian two's share stays, and custodian three's is gone")
	require.Equal(t, uint32(2), held[0].Index)
}

// The machine that was replaced has no word here once the set in force has
// changed: what it released here of a key not yet assembled is dropped, and
// so is its refusal. The others' stay.
func TestCustody_TheMachineThatWasReplacedHasNoWordHere(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	n := &naming{kid: g5.kid, older: []ids.KeyID{g4.kid}}
	l := makeLineageFixture(t, func(c *Config) { c.Custody.Assembling = n.assembling })
	// Custodians three and two refuse the newest generation; one releases.
	_, _, err := l.answers(3, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	_, _, err = l.answers(1, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	v := l.view(t)
	require.Len(t, v.Refused, 1)
	require.Len(t, v.Keys[0].Held, 1)

	// Custodian three is replaced: its refusal is no word here any more.
	l.keep([]byte("one"), nil)
	_, _, err = l.answers(2, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	v = l.view(t)
	require.Equal(t, string(g5.kid), v.Assembling, "one refusal stands, of custodian two: the destination does not step back")
	require.Len(t, v.Refused, 1)
	require.Len(t, v.Refused[0].Refusals, 1)
	require.Equal(t, uint32(2), v.Refused[0].Refusals[0].Index, "the refusal that stands is custodian two's")
	require.Len(t, v.Keys[0].Held, 1, "custodian one's share stays")
	require.Equal(t, uint32(1), v.Keys[0].Held[0].Index)
}

// What the copy of the outbox keeps and is not taken changes nothing, and
// the custody view says why: a lineage that does not hold, one of a set of
// another size, one whose places are not each held once, one of no
// re-dealing, one longer than a lineage may be, one that cannot be read.
// Taken, a lineage is carried further or not at all: the same again changes
// nothing, one that goes another way is not taken, and a lineage no longer
// kept leaves the set held as it is — whether the copy keeps none when it
// is read, or drops it between the two reads of one following.
func TestCustody_ALineageThatIsNotTakenChangesNothing(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	l.sets["small"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, "reserve-1": 2}, Redealings: []string{firstReplacement}}
	l.sets["twice"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 1, "reserve-1": 3}, Redealings: []string{firstReplacement}}
	l.sets["empty"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, custodianKID(3): 3}}
	l.sets["another"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, "reserve-1": 3}, Redealings: []string{secondReplacement, firstReplacement}}
	// One that carries the lineage held further, and would be taken.
	l.sets["further"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, "reserve-1": 3}, Redealings: []string{firstReplacement, secondReplacement}}
	g := dealGenomeKey(t, 3)
	for name, c := range map[string]struct {
		kept []byte
		err  error
		want string
	}{
		"what does not hold":        {[]byte("junk"), nil, "the lineage does not hold"},
		"a set of two":              {[]byte("small"), nil, "it shows a set of 2 custodians; the policy names 3"},
		"a place held twice":        {[]byte("twice"), nil, "whose places are not each of 1 to 3 once"},
		"no re-dealing at all":      {[]byte("empty"), nil, "it does not carry further the lineage"},
		"more than a lineage is":    {make([]byte, sentinel.MaxLineageBytes+1), nil, "a lineage of"},
		"a copy that does not read": {nil, errors.New("the disk does not answer"), "the disk does not answer"},
	} {
		l.keep(c.kept, c.err)
		_, err := l.releaseByReserve(g)
		require.Error(t, err, name)
		v := l.view(t)
		require.Contains(t, v.LineageRefused, c.want, name)
		require.Contains(t, v.LineageRefused, "is not taken", name)
		require.Empty(t, v.InForce, name)
		require.Len(t, v.Custodians, 3, name)
		require.Equal(t, "custodian-3", v.Custodians[2].SigningKeyID, name)
	}

	// Taken, it is carried further or not at all.
	l.keep([]byte("one"), nil)
	_, err := l.releaseByReserve(g)
	require.NoError(t, err)
	for i, c := range []struct {
		name    string
		kept    []byte
		dropped bool
		refused string
	}{
		{"the same lineage", []byte("one"), false, ""},
		{"a lineage no longer kept", nil, false, ""},
		{"a lineage that is there at the first read, and gone at the second", []byte("further"), true, ""},
		{"a lineage another way", []byte("another"), false, "it does not carry further"},
	} {
		l.keep(c.kept, nil)
		if c.dropped {
			l.mu.Lock()
			l.dropAfter = 1
			l.mu.Unlock()
		}
		_, err := l.release(2, dealGenomeKey(t, uint64(4+i)))
		require.NoError(t, err, c.name)
		v := l.view(t)
		require.Equal(t, firstReplacement, v.InForce, c.name)
		require.Len(t, v.Custodians, 3, c.name)
		require.Equal(t, "reserve-1", v.Custodians[2].SigningKeyID, c.name)
		if c.refused == "" {
			require.Empty(t, v.LineageRefused, "%s is no refusal", c.name)
		} else {
			require.Contains(t, v.LineageRefused, c.refused, c.name)
		}
	}
}

// A destination that follows the set in force reads a lineage, holds it to
// the policy and keeps one a custodian carries: all three, or none.
func TestCustody_AllOrNoneOfTheLineageItsHoldingAndItsKeeping(t *testing.T) {
	t.Parallel()
	for name, tune := range map[string]func(c *Custody){
		"a lineage and no way to hold it":  func(c *Custody) { c.SetOf = nil },
		"a way to hold and no lineage":     func(c *Custody) { c.Lineage = nil },
		"no way to keep what is carried":   func(c *Custody) { c.KeepLineage = nil },
		"only a way to keep what is given": func(c *Custody) { c.Lineage, c.SetOf = nil, nil },
	} {
		cfg := Config{Custody: &Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 1, "b": 2},
			Lineage: func() ([]byte, error) { return nil, nil }, SetOf: func([]byte) (InForce, error) { return InForce{}, nil },
			KeepLineage: func([]byte) error { return nil }}}
		tune(cfg.Custody)
		_, err := cfg.Custody.checked()
		require.ErrorContains(t, err, "all three, or none", name)
	}
	none := Config{Custody: &Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 1, "b": 2}}}
	_, err := none.Custody.checked()
	require.NoError(t, err, "a destination that follows no set in force")
}
