// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
)

// releaseCarrying has the machine that signs through coord release its
// share of the place at, of each key, its handshake carrying lineage.
func releaseCarrying(coord *kms.Coordinator, at uint32, lineage []byte, gs ...genomeKey) (kms.CoordinationResult, error) {
	req := kms.CoordinationRequest{
		DecisionID: ids.DecisionID("dec-of-" + string(coord.SigningKeyID())), DestinationKind: tee.ProviderSimulated, DestinationEndpoint: "https://standby.test",
		OpenFor: func() stdtime.Duration { return 10 * stdtime.Minute }, Lineage: lineage,
	}
	for _, g := range gs {
		req.KeysToRelease = append(req.KeysToRelease, g.material(at))
	}
	return coord.CoordinateRestore(context.Background(), req)
}

// refusalOf is the destination's own refusal of a handshake inside what a
// custodian's coordinator returns: the coordinator says the handshake
// failed — of the destination's doing, on an answer its TEE did not sign
// (kms.DestinationError) —, an operational error that the custodian comes
// again after, and the refusal is its cause.
func refusalOf(t *testing.T, err error) error {
	t.Helper()
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryOperational, shared_errors.CategoryOf(err), "a custodian comes again after its handshake is refused: %v", err)
	var of *kms.DestinationError
	require.ErrorAs(t, err, &of)
	require.False(t, of.Attested, "a refused handshake carries nothing a TEE signed")
	cause := errors.Unwrap(of.Err)
	require.Error(t, cause, "the coordinator's error carries the destination's refusal")
	return cause
}

// A machine that came in by a re-dealing carries the lineage of its set in
// its handshake (ADR 0042, decision 9), and is heard in that same
// handshake: the destination's copy of the outbox keeps no lineage — after
// the primary is lost the copying stops —, so without it the machine is no
// custodian here. The lineage is kept where the copy keeps one before the
// set it shows is heard, and a destination started again on that copy
// hears the set still. The share of the machine that came in, with
// custodian one's, gives the key; custodian three, which it replaced, is
// heard no more.
func TestCustody_AMachineThatCameInShowsItsSetInItsHandshake(t *testing.T) {
	t.Parallel()
	var cfg Config
	l := makeLineageFixture(t, func(c *Config) { cfg = *c })
	g := dealGenomeKey(t, 3)
	_, err := releaseCarrying(l.reserve, 3, nil, g)
	require.ErrorContains(t, err, `signing key "reserve-1" is not a custodian's in this destination's failover policy: no machine of the set in force signs under it`)

	_, err = releaseCarrying(l.reserve, 3, []byte("one"), g)
	require.NoError(t, err)
	l.mu.Lock()
	require.Equal(t, []byte("one"), l.kept, "the copy keeps the lineage carried")
	require.Equal(t, []string{""}, l.keptWhile, "kept once, while the destination heard the policy's own set still")
	l.mu.Unlock()
	v := l.view(t)
	require.Equal(t, firstReplacement, v.InForce)
	require.Empty(t, v.LineageRefused)
	require.Equal(t, []CustodianView{{1, "custodian-1"}, {2, "custodian-2"}, {3, "reserve-1"}}, v.Custodians)
	_, err = l.release(3, g)
	require.ErrorContains(t, err, `signing key "custodian-3" is not a custodian's in this destination's failover policy`)
	_, err = l.release(1, g)
	require.NoError(t, err)
	require.Equal(t, g.key, l.registered.key(g.kid))

	// Started again on the same copy, the destination hears the set the
	// lineage carried shows.
	again, err := NewReceiver(cfg)
	require.NoError(t, err)
	if _, index, ok := again.custodianKey("reserve-1"); !ok || index != 3 {
		t.Fatalf("started again, the destination takes a question of the machine that came in: place %d, %v", index, ok)
	}
	if _, _, ok := again.custodianKey(string(custodianKID(3))); ok {
		t.Fatal("started again, the destination takes a question of the custodian that was replaced")
	}
}

// What a handshake carries and is not taken changes nothing, and is said.
// A lineage that does not hold, or that cannot be kept, is not taken: the
// machine that came in is not heard, and the refusal says why its
// lineage was not taken too; the copy keeps what it kept. Once a lineage is
// taken, one that shows the set heard — the same bytes, or other bytes of
// the same re-dealings — or a set before it has nothing to take, and is no
// fault; one that goes another way is not taken, and the custodian that
// carried it, heard, releases all the same.
func TestCustody_ALineageInAHandshakeThatIsNotTakenChangesNothing(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	l.sets["one again"] = l.sets["one"]
	l.sets["policy"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, custodianKID(3): 3}}
	l.sets["another"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, "reserve-1": 3}, Redealings: []string{secondReplacement, firstReplacement}}
	g := dealGenomeKey(t, 3)

	for name, c := range map[string]struct {
		lineage []byte
		keepErr error
		want    string
	}{
		"a lineage that does not hold":  {[]byte("junk"), nil, "the lineage does not hold"},
		"a lineage that is not kept":    {[]byte("one"), errors.New("the disk is full"), "the disk is full"},
		"one whose file is not written": {[]byte("one"), fmt.Errorf("keep it: %w", closedFile), "keep it: open lineage.json: permission denied"},
	} {
		l.mu.Lock()
		l.keepErr = c.keepErr
		l.mu.Unlock()
		_, err := releaseCarrying(l.reserve, 3, c.lineage, g)
		require.ErrorContains(t, err, "no machine of the set in force signs under it", name)
		require.ErrorContains(t, err, "the lineage the request carries was not taken: "+c.want, name)
		require.Equal(t, shared_errors.CategoryAuthority, shared_errors.CategoryOf(refusalOf(t, err)), name)
		v := l.view(t)
		require.Contains(t, v.LineageRefused, "the lineage a custodian carried in its handshake is not taken: "+c.want, name)
		require.Empty(t, v.InForce, name)
		require.Equal(t, "custodian-3", v.Custodians[2].SigningKeyID, name)
		l.mu.Lock()
		require.Nil(t, l.kept, name)
		l.mu.Unlock()
	}
	l.mu.Lock()
	l.keepErr = nil
	l.mu.Unlock()

	// Taken; then each of these has nothing to take, or is not taken.
	_, err := releaseCarrying(l.reserve, 3, []byte("one"), g)
	require.NoError(t, err)
	for i, c := range []struct {
		name, refused string
		lineage       []byte
	}{
		{"the same lineage", "", []byte("one")},
		{"other bytes of the same re-dealings", "", []byte("one again")},
		{"the policy's own set", "", []byte("policy")},
		{"a lineage another way", "it goes another way than the lineage of the set this destination holds in force", []byte("another")},
	} {
		l.mu.Lock()
		held := l.held
		l.mu.Unlock()
		_, err := releaseCarrying(l.coords[2], 2, c.lineage, dealGenomeKey(t, uint64(4+i)))
		require.NoError(t, err, c.name)
		if i == 0 {
			l.mu.Lock()
			require.Equal(t, held, l.held, "the lineage taken, carried again, is not held to the policy again")
			l.mu.Unlock()
		}
		v := l.view(t)
		require.Equal(t, firstReplacement, v.InForce, c.name)
		require.Equal(t, "reserve-1", v.Custodians[2].SigningKeyID, c.name)
		if c.refused == "" {
			require.Empty(t, v.LineageRefused, "%s is no refusal", c.name)
		} else {
			require.Contains(t, v.LineageRefused, c.refused, c.name)
		}
		l.mu.Lock()
		require.Equal(t, []byte("one"), l.kept, "%s: the copy keeps the lineage taken", c.name)
		require.Len(t, l.keptWhile, 1, "%s: nothing more is kept", c.name)
		l.mu.Unlock()
	}
}

// closedFile is what a file gives that is closed to the daemon's user.
var closedFile = &fs.PathError{Op: "open", Path: "/var/lib/vault/copy/lineage.json", Err: syscall.EACCES}

// Why a lineage a custodian carried is not taken stands whole in the
// destination's own log, whatever comes of the handshake. The custodian is told
// the reason, and nothing of where the destination keeps its files.
func TestCustody_WhereALineageWasToBeKeptIsForTheDestinationsLog(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		kid    ids.KeyID
		status int
		log    string
		answer string
	}{
		"the machine that came in is refused": {"reserve-1", http.StatusForbidden, "crosscloud handshake rejected",
			"signs under it; the lineage the request carries was not taken: open lineage.json: permission denied\""},
		"a custodian that is heard is answered": {custodianKID(1), http.StatusOK, "crosscloud handshake answered", ""},
	} {
		l := makeLineageFixture(t)
		l.keepErr = closedFile
		var log bytes.Buffer
		h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver, Logger: slog.New(slog.NewTextHandler(&log, nil))})
		require.NoError(t, err)
		req := signedHandshake(t, l.source, c.kid, "req-1", tee.ProviderSimulated, mustRandomBytes(t, tee.NonceMinBytes))
		req.SchemaVersion, req.CustodyLineage = cchr.SchemaVersionLineage, []byte("one")
		require.NoError(t, req.SignWith(l.source))
		raw, err := json.Marshal(req)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		h.HandleHandshake(w, httptest.NewRequest(http.MethodPost, "/v1/crosscloud/handshake", bytes.NewReader(raw)))
		require.Equal(t, c.status, w.Code, "%s: %s", name, w.Body)
		require.Contains(t, w.Body.String(), c.answer, name)
		require.NotContains(t, w.Body.String(), "/var/lib/vault", name)
		require.Contains(t, log.String(), `level=WARN msg="crosscloud handshake: the lineage the custodian carried is not taken" request_id=req-1 custodian=`+
			string(c.kid)+` reason="open /var/lib/vault/copy/lineage.json: permission denied"`, name)
		require.Contains(t, log.String(), c.log, name)
		require.NotContains(t, l.view(t).LineageRefused, "/var/lib/vault", name)
	}
}

// The destination's log says of each lineage that a custodian carried whether it
// is taken, whatever comes of the handshake; of one that carries none it says
// neither.
func TestCustody_WhatTheLogSaysOfALineageCarried(t *testing.T) {
	t.Parallel()
	const carried = "the lineage the custodian carried is "
	for lineage, says := range map[string]string{
		"":     "",
		"one":  `level=INFO msg="crosscloud handshake: ` + carried + `taken, and this destination hears the set in force it shows" request_id=req-1 custodian=` + string(custodianKID(1)),
		"none": `level=WARN msg="crosscloud handshake: ` + carried + `not taken" request_id=req-1 custodian=` + string(custodianKID(1)),
	} {
		for _, status := range []int{http.StatusOK, http.StatusForbidden} { // refused for its suites: what came of the lineage is said all the same
			l := makeLineageFixture(t)
			var log bytes.Buffer
			h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver, Logger: slog.New(slog.NewTextHandler(&log, nil))})
			require.NoError(t, err)
			req := signedHandshake(t, l.source, custodianKID(1), "req-1", tee.ProviderSimulated, mustRandomBytes(t, tee.NonceMinBytes))
			if status != http.StatusOK {
				req.KEMSuites = []string{"hpke-of-nobody-v2"}
			}
			if lineage != "" {
				req.SchemaVersion, req.CustodyLineage = cchr.SchemaVersionLineage, []byte(lineage)
			}
			require.NoError(t, req.SignWith(l.source))
			raw, err := json.Marshal(req)
			require.NoError(t, err)
			w := httptest.NewRecorder()
			h.HandleHandshake(w, httptest.NewRequest(http.MethodPost, "/v1/crosscloud/handshake", bytes.NewReader(raw)))
			require.Equal(t, status, w.Code, "%q: %s", lineage, w.Body)
			require.Contains(t, log.String(), says, lineage)
			require.Equal(t, min(len(says), 1), strings.Count(log.String(), carried), "%q: %s", lineage, &log)
		}
	}
}

// A lineage that is taken is said in the log too, where the handshake that
// carried it is refused for something else.
func TestCustody_ALineageTakenIsSaidBesideARefusal(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	req := signedHandshake(t, l.source, "reserve-1", "req-1", tee.ProviderSimulated, mustRandomBytes(t, tee.NonceMinBytes))
	req.SchemaVersion, req.CustodyLineage, req.KEMSuites = cchr.SchemaVersionLineage, []byte("one"), []string{"hpke-of-nobody-v2"}
	require.NoError(t, req.SignWith(l.source))
	resp, err := l.receiver.HandleHandshakeRequest(req)
	require.ErrorContains(t, err, "none of the KEM suites")
	require.Equal(t, HandshakeResponse{LineageTaken: true}, resp)
}

// What the destination knows of a lineage costs nothing, and waits for no
// following under way (ADR 0042, decision 9). Each machine gives its own
// bytes of the lineage held — its own records that the re-dealings stand
// — and comes again with them: bytes a signer carried before that had
// nothing to take are not held to the policy again, and what another
// signer carries meanwhile puts out nothing of them. The copy of the
// outbox may come to keep other bytes of the lineage held, the sentinel's
// over the custodian's: they are held to the policy once, and are no
// fault; a lineage that holds and does not carry the lineage held further
// is held once, and said. While a following holds a lineage to the policy,
// however long it takes, a custodian whose handshake carries what the
// destination knows releases its share, and is not kept waiting.
func TestCustody_WhatTheDestinationKnowsOfALineageCostsNothing(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	l.sets["one again"] = l.sets["one"]
	l.sets["policy"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, custodianKID(3): 3}}
	l.sets["further"] = InForce{Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, "reserve-1": 3}, Redealings: []string{firstReplacement, secondReplacement}}
	_, err := releaseCarrying(l.reserve, 3, []byte("one"), dealGenomeKey(t, 3))
	require.NoError(t, err)

	// Carried.
	before := l.heldSoFar()
	_, err = releaseCarrying(l.coords[2], 2, []byte("one again"), dealGenomeKey(t, 4))
	require.NoError(t, err)
	require.Equal(t, before+1, l.heldSoFar(), "other bytes of the lineage held, carried the first time, are held to the policy")
	_, err = releaseCarrying(l.reserve, 3, []byte("policy"), dealGenomeKey(t, 5))
	require.NoError(t, err)
	require.Equal(t, before+2, l.heldSoFar(), "another machine's bytes are its own")
	for i := range 3 {
		_, err = releaseCarrying(l.coords[2], 2, []byte("one again"), dealGenomeKey(t, uint64(6+i)))
		require.NoError(t, err)
	}
	require.Equal(t, before+2, l.heldSoFar(), "carried again by the same custodian, they are not held again, whatever another carried meanwhile")
	require.Empty(t, l.view(t).LineageRefused)

	// Kept.
	for _, c := range []struct {
		name, kept, refused string
	}{
		{"other bytes of the lineage held", "one again", ""},
		{"a lineage that does not carry it further", "policy", "it does not carry further"},
	} {
		l.keep([]byte(c.kept), nil)
		before = l.heldSoFar()
		for i := range 3 {
			_, err := l.release(1, dealGenomeKey(t, uint64(10+i)))
			require.NoError(t, err, c.name)
		}
		require.Equal(t, before+1, l.heldSoFar(), "%s, kept in the copy, is held to the policy once", c.name)
		if v := l.view(t); c.refused == "" {
			require.Empty(t, v.LineageRefused, c.name)
		} else {
			require.Contains(t, v.LineageRefused, c.refused, c.name)
		}
		require.Equal(t, firstReplacement, l.view(t).InForce, c.name)
	}

	// A following under way: custodian one carries a lineage that takes the
	// set further, and its holding waits.
	gate := make(chan struct{})
	l.mu.Lock()
	l.wait = map[string]chan struct{}{"further": gate}
	l.mu.Unlock()
	slow := make(chan error, 1)
	go func() {
		_, err := releaseCarrying(l.coords[1], 1, []byte("further"), dealGenomeKey(t, 20))
		slow <- err
	}()
	require.Eventually(t, func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.waiting == 1
	}, 10*stdtime.Second, stdtime.Millisecond, "custodian one's lineage is not being held")
	known := make(chan error, 1)
	go func() {
		_, err := releaseCarrying(l.coords[2], 2, []byte("one again"), dealGenomeKey(t, 21))
		known <- err
	}()
	select {
	case err := <-known:
		require.NoError(t, err)
	case <-stdtime.After(10 * stdtime.Second):
		t.Error("custodian two, carrying bytes the destination knows, waited for the following under way")
	}
	close(gate)
	require.NoError(t, <-slow)
	if t.Failed() {
		require.NoError(t, <-known)
		t.FailNow()
	}
	require.Equal(t, secondReplacement, l.view(t).InForce, "custodian one's lineage, held, is taken")
}

// A destination that follows no set in force — its policy names no
// reserve — refuses a handshake that carries a lineage: no custodian of
// such a policy has one to carry.
func TestCustody_ADestinationThatFollowsNoSetRefusesAHandshakeThatCarriesALineage(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	_, err := releaseCarrying(f.coords[1], 1, []byte("one"), dealGenomeKey(t, 3))
	require.ErrorContains(t, err, "the request carries the lineage of a set of custodians, and this destination follows no set in force")
	require.Equal(t, shared_errors.CodeCrossFieldInconsistent, shared_errors.CodeOf(refusalOf(t, err)))
}

// A lineage is bound alike wherever it is carried or kept: in a handshake,
// in a sentinel's outbox and its copies, and in a machine's store of
// re-dealings.
func TestCustody_ALineageIsBoundAlikeWhereverItGoes(t *testing.T) {
	t.Parallel()
	require.Equal(t, sentinel.MaxLineageBytes, cchr.MaxCustodyLineageBytes)
	require.Equal(t, kept.MaxLineageBytes, cchr.MaxCustodyLineageBytes)
}

// The handshake route reads a body up to what a handshake with a lineage
// of the bound takes, and the other routes up to 4 MiB: a body past 4 MiB
// reaches the handshake's reading of the request, and one past the bound
// does not.
func TestHTTPHandler_AHandshakeIsReadUpToWhatALineageTakes(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver})
	require.NoError(t, err)
	for name, c := range map[string]struct {
		route string
		size  int
		want  string
	}{
		"a handshake past 4 MiB":       {"/v1/crosscloud/handshake", maxBody + 1, "invalid JSON body"},
		"a handshake past the bound":   {"/v1/crosscloud/handshake", maxHandshakeBody + 1, "request body too large"},
		"a token past 4 MiB":           {"/v1/crosscloud/token", maxBody + 1, "request body too large"},
		"a refusal past 4 MiB":         {"/v1/crosscloud/refusal", maxBody + 1, "request body too large"},
		"a holding question past 4MiB": {"/v1/crosscloud/holding", maxBody + 1, "request body too large"},
	} {
		w := httptest.NewRecorder()
		h.Routes()[c.route](w, httptest.NewRequest(http.MethodPost, c.route, bytes.NewReader(bytes.Repeat([]byte{'x'}, c.size))))
		require.Equal(t, http.StatusBadRequest, w.Code, name)
		require.Contains(t, w.Body.String(), c.want, name)
	}
	require.Greater(t, maxHandshakeBody, maxBody+cchr.MaxCustodyLineageBytes, "a lineage of the bound, in base64, fits the handshake's body")
}
