// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// dealt is a genome key split two of three, as a sentinel deals it.
type dealt struct {
	keyID  ids.KeyID
	key    []byte
	shares []keyshare.Share
	cm     keyshare.Commitments
}

func deal(t *testing.T, keyID string) dealt {
	t.Helper()
	key := make([]byte, keyshare.KeySize)
	_, err := rand.Read(key)
	require.NoError(t, err)
	shares, cm, err := keyshare.Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	return dealt{keyID: ids.KeyID(keyID), key: key, shares: shares, cm: cm}
}

// material is what the custodian with the given index releases of d: its
// share and where the share stands in the sharing.
func (d dealt) material(index int) KeyMaterial {
	sh := d.shares[index-1]
	return KeyMaterial{
		KeyID: d.keyID, Purpose: krt.PurposeSealingShare, Plaintext: sh.Bytes(),
		Share: &krt.Share{Scheme: keyshare.Scheme, Index: sh.Index, Commitments: d.cm},
	}
}

func shareRequest(f *fixture, m ...KeyMaterial) CoordinationRequest {
	req := validRequest(f)
	req.KeysToRelease, req.OpenFor = m, openFor(10*time.Minute)
	return req
}

// openFor is a custodian's decision with that much of its life left.
func openFor(left time.Duration) func() time.Duration {
	return func() time.Duration { return left }
}

// A custodian whose set a re-dealing made carries the lineage of that set
// in its handshake, under its signature (ADR 0042, decision 9): the
// request is of schema 3, and changed, the handshake does not verify. A
// custodian of the policy's own set carries none, and its request is of
// schema 2, as a single authority's is: a destination that has not moved
// reads it as it did.
func TestCoordinateRestore_AHandshakeCarriesTheCustodiansLineage(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	f := makeFixture(t)
	req := shareRequest(f, d.material(2))
	req.Lineage = []byte("the lineage of a set of custodians")
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	require.Len(t, f.transport.sentHandshakes, 1)
	hs := f.transport.sentHandshakes[0]
	require.Equal(t, cchr.SchemaVersionLineage, hs.SchemaVersion)
	require.Equal(t, req.Lineage, hs.CustodyLineage)
	require.NoError(t, hs.VerifySignature(f.keyStore))
	hs.CustodyLineage = []byte("another lineage")
	require.Error(t, hs.VerifySignature(f.keyStore), "the lineage is under the signature")

	f = makeFixture(t)
	_, err = f.coord.CoordinateRestore(context.Background(), shareRequest(f, d.material(2)))
	require.NoError(t, err)
	require.Len(t, f.transport.sentHandshakes, 1)
	require.Empty(t, f.transport.sentHandshakes[0].CustodyLineage)
	require.Equal(t, uint16(2), f.transport.sentHandshakes[0].SchemaVersion)
}

// A custodian releases its share by the release a single authority
// releases a key by: the same handshake, attestation and policy, the
// same three events on its record. What travels is a token of shares —
// the share under a label of its own, bound to its place in the sharing
// — and what the record says is which share of which sharing it was.
func TestCoordinateRestore_ReleasesAShare(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	res, err := f.coord.CoordinateRestore(context.Background(), shareRequest(f, d.material(2)))
	require.NoError(t, err)

	require.Len(t, f.auditChain.events, 3)
	require.Equal(t, audit_event.KindKeyReleaseAuthorized, f.auditChain.events[2].Kind)
	var recorded struct {
		KeyIDs []string        `json:"key_ids"`
		Shares []ReleasedShare `json:"shares"`
	}
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &recorded))
	require.Equal(t, []string{string(d.keyID)}, recorded.KeyIDs)
	require.Equal(t, []ReleasedShare{{KeyID: d.keyID, Index: 2, Threshold: 2, Sharing: d.cm.ID()}}, recorded.Shares)

	require.Len(t, f.transport.sentTokens, 1)
	tok := f.transport.sentTokens[0]
	require.NoError(t, tok.Validate())
	require.NoError(t, tok.VerifySignature(f.keyStore))
	require.Equal(t, krt.SchemaVersionShares, tok.SchemaVersion)
	require.Equal(t, res.TokenID, tok.TokenID)
	require.Len(t, tok.Wrapped, 1)
	w := tok.Wrapped[0]
	require.Equal(t, krt.PurposeSealingShare, w.Purpose)
	require.Equal(t, &krt.Share{Scheme: keyshare.Scheme, Index: 2, Commitments: d.cm}, w.Share)
	require.Equal(t, shareWrapAAD(tok.TokenID, tok.DestinationMeasurement, d.keyID, *w.Share), w.AAD)
	require.NotEqual(t, canonicalWrapAAD(tok.TokenID, tok.DestinationMeasurement, d.keyID), w.AAD, "a share is not bound as a key is")

	// The destination's handshake key opens it as a share, and as nothing else.
	plain, err := Suite(w.Suite).Unwrap(PurposeCrossCloudShare, w.Ciphertext, f.transport.recipientPriv, w.AAD)
	require.NoError(t, err)
	got, err := keyshare.ParseShare(plain)
	require.NoError(t, err)
	require.Equal(t, d.shares[1], got)
	require.NoError(t, d.cm.Check(got))
	_, err = Suite(w.Suite).Unwrap(PurposeCrossCloudDEK, w.Ciphertext, f.transport.recipientPriv, w.AAD)
	require.Error(t, err, "a share opened under the label of a key")
	require.False(t, bytes.Contains(w.Ciphertext, d.key))
}

// Two custodians' releases, each its own handshake and its own token,
// give the destination two shares that combine to the key; either alone
// gives nothing.
func TestCoordinateRestore_TwoReleasesGiveTheKey(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	var got []keyshare.Share
	for _, index := range []int{1, 3} {
		f := makeFixture(t) // each custodian is an authority of its own
		_, err := f.coord.CoordinateRestore(context.Background(), shareRequest(f, d.material(index)))
		require.NoError(t, err)
		w := f.transport.sentTokens[0].Wrapped[0]
		plain, err := Suite(w.Suite).Unwrap(PurposeCrossCloudShare, w.Ciphertext, f.transport.recipientPriv, w.AAD)
		require.NoError(t, err)
		sh, err := keyshare.ParseShare(plain)
		require.NoError(t, err)
		got = append(got, sh)
	}
	key, err := keyshare.Combine(got, d.cm)
	require.NoError(t, err)
	require.Equal(t, d.key, key)
	_, err = keyshare.Combine(got[:1], d.cm)
	require.ErrorContains(t, err, "needs 2 shares")
}

// One custodian's shares of two keys — of two generations — travel in one
// token, each bound to its own key and sharing.
func TestCoordinateRestore_SharesOfTwoKeysInOneRelease(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	newer, older := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb"), deal(t, "genome-cccccccccccc-g2-dddddddddddd")
	_, err := f.coord.CoordinateRestore(context.Background(), shareRequest(f, newer.material(3), older.material(3)))
	require.NoError(t, err)
	tok := f.transport.sentTokens[0]
	require.NoError(t, tok.Validate())
	require.Len(t, tok.Wrapped, 2)
	require.NotEqual(t, tok.Wrapped[0].AAD, tok.Wrapped[1].AAD)
	for i, d := range []dealt{newer, older} {
		w := tok.Wrapped[i]
		plain, err := Suite(w.Suite).Unwrap(PurposeCrossCloudShare, w.Ciphertext, f.transport.recipientPriv, w.AAD)
		require.NoError(t, err)
		sh, err := keyshare.ParseShare(plain)
		require.NoError(t, err)
		require.NoError(t, d.cm.Check(sh), "share %d against its own sharing", i)
		// under the other entry's binding it does not open
		_, err = Suite(w.Suite).Unwrap(PurposeCrossCloudShare, w.Ciphertext, f.transport.recipientPriv, tok.Wrapped[1-i].AAD)
		require.Error(t, err)
	}
}

// What is not a share of the sharing it names is refused before anything
// is sent: no handshake, nothing on the record.
func TestCoordinateRestore_RefusesWhatIsNotTheShareItSays(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	other := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	spoiled := d.material(2)
	spoiled.Plaintext = append([]byte{}, spoiled.Plaintext...)
	spoiled.Plaintext[len(spoiled.Plaintext)-1] ^= 1
	for name, tc := range map[string]struct {
		material []KeyMaterial
		category shared_errors.Category
		want     string
	}{
		"the purpose of a share, no sharing": {[]KeyMaterial{{KeyID: d.keyID, Purpose: krt.PurposeSealingShare, Plaintext: d.shares[0].Bytes()}}, shared_errors.CategoryStructural, "does not say of which sharing"},
		"a share under the purpose of a key": {[]KeyMaterial{func() KeyMaterial { m := d.material(1); m.Purpose = krt.PurposeSealing; return m }()}, shared_errors.CategoryStructural, "its Purpose must be PurposeSealingShare"},
		"another scheme": {[]KeyMaterial{func() KeyMaterial {
			m := d.material(1)
			s := *m.Share
			s.Scheme = "shamir-gf256"
			m.Share = &s
			return m
		}()}, shared_errors.CategoryStructural, `a share of scheme "shamir-gf256"`},
		"bytes that are no share":     {[]KeyMaterial{func() KeyMaterial { m := d.material(1); m.Plaintext = d.key; return m }()}, shared_errors.CategoryStructural, "a share is 100 bytes"},
		"another index than it names": {[]KeyMaterial{func() KeyMaterial { m := d.material(1); s := *m.Share; s.Index = 2; m.Share = &s; return m }()}, shared_errors.CategoryStructural, "is the share with index 1, named as index 2"},
		"a spoiled share":             {[]KeyMaterial{spoiled}, shared_errors.CategoryIntegrity, "the share with index 2 does not check against the commitments"},
		"a share of another sharing":  {[]KeyMaterial{func() KeyMaterial { m := d.material(1); m.Plaintext = other.shares[0].Bytes(); return m }()}, shared_errors.CategoryIntegrity, "does not check against the commitments"},
		"commitments that are no points": {[]KeyMaterial{func() KeyMaterial {
			m := d.material(1)
			s := *m.Share
			s.Commitments = [][]byte{{1}, {2}}
			m.Share = &s
			return m
		}()}, shared_errors.CategoryIntegrity, "commitment 0"},
		"a key beside a share":                 {[]KeyMaterial{d.material(1), validKeyMaterial()[0]}, shared_errors.CategoryStructural, "of keys or of shares of keys, not of both"},
		"a share beside a key":                 {[]KeyMaterial{validKeyMaterial()[0], d.material(1)}, shared_errors.CategoryStructural, "of keys or of shares of keys, not of both"},
		"two shares of one sharing of a key":   {[]KeyMaterial{d.material(1), d.material(2)}, shared_errors.CategoryStructural, "share 1 is of place 2, share 0 of place 1; a custodian releases at its place"},
		"shares of two sharings at two places": {[]KeyMaterial{d.material(1), anotherSharing(t, d).material(2)}, shared_errors.CategoryStructural, "share 1 is of place 2, share 0 of place 1; a custodian releases at its place"},
		"one share twice":                      {[]KeyMaterial{d.material(2), d.material(2)}, shared_errors.CategoryStructural, "kms.CoordinateRestore: share 1 is a second share of one sharing of key"},
	} {
		f := makeFixture(t)
		_, err := f.coord.CoordinateRestore(context.Background(), shareRequest(f, tc.material...))
		require.Error(t, err, name)
		require.Equal(t, tc.category, shared_errors.CategoryOf(err), "%s: %v", name, err)
		require.ErrorContains(t, err, tc.want, name)
		require.Empty(t, f.auditChain.events, "%s: nothing on the record", name)
		require.Empty(t, f.transport.sentHandshakes, "%s: no handshake", name)
		require.Empty(t, f.transport.sentTokens, name)
	}
}

// The binding of a wrapped share covers the token, the destination, the
// key, the scheme, the index and the commitments, each behind its length;
// the value for a fixed input is fixed here.
func TestShareWrapAAD_BindsEveryPart(t *testing.T) {
	t.Parallel()
	share := krt.Share{Scheme: keyshare.Scheme, Index: 2, Commitments: [][]byte{bytes.Repeat([]byte{2}, 49), bytes.Repeat([]byte{3}, 49)}}
	measurement := bytes.Repeat([]byte{0x42}, 48)
	base := shareWrapAAD("tok-1", measurement, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb", share)
	require.Len(t, base, 32)
	// Computed apart from this code, in Python's hashlib, from the
	// definition in ShareWrapAAD's comment and in keyshare.Commitments.ID.
	require.Equal(t, "e1d17f8be3867200337aeedcb160976cb8b1871363d79798ed20b17bed6f881a", hex.EncodeToString(base), "the fixed value")

	edit := func(f func(tok *ids.DecisionID, m *[]byte, kid *ids.KeyID, s *krt.Share)) []byte {
		tok, m, kid := ids.DecisionID("tok-1"), append([]byte{}, measurement...), ids.KeyID("genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
		s := krt.Share{Scheme: share.Scheme, Index: share.Index, Commitments: [][]byte{append([]byte{}, share.Commitments[0]...), append([]byte{}, share.Commitments[1]...)}}
		f(&tok, &m, &kid, &s)
		return shareWrapAAD(tok, m, kid, s)
	}
	for name, aad := range map[string][]byte{
		"the token":       edit(func(tok *ids.DecisionID, _ *[]byte, _ *ids.KeyID, _ *krt.Share) { *tok = "tok-2" }),
		"the measurement": edit(func(_ *ids.DecisionID, m *[]byte, _ *ids.KeyID, _ *krt.Share) { (*m)[0] ^= 1 }),
		"the key": edit(func(_ *ids.DecisionID, _ *[]byte, kid *ids.KeyID, _ *krt.Share) {
			*kid = "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb"
		}),
		"the scheme":        edit(func(_ *ids.DecisionID, _ *[]byte, _ *ids.KeyID, s *krt.Share) { s.Scheme += "x" }),
		"the index":         edit(func(_ *ids.DecisionID, _ *[]byte, _ *ids.KeyID, s *krt.Share) { s.Index = 3 }),
		"a commitment":      edit(func(_ *ids.DecisionID, _ *[]byte, _ *ids.KeyID, s *krt.Share) { s.Commitments[1][0] ^= 1 }),
		"where a part ends": edit(func(tok *ids.DecisionID, m *[]byte, _ *ids.KeyID, _ *krt.Share) { *tok = "tok-1B"; *m = (*m)[1:] }),
		"one more of them": edit(func(_ *ids.DecisionID, _ *[]byte, _ *ids.KeyID, s *krt.Share) {
			s.Commitments = append(s.Commitments, s.Commitments[0])
		}),
	} {
		require.NotEqual(t, base, aad, "%s is bound", name)
	}
	require.Equal(t, base, edit(func(*ids.DecisionID, *[]byte, *ids.KeyID, *krt.Share) {}), "the same input, the same value")
}

// A release of whole keys is recorded as it was: its event names no shares.
func TestCoordinateRestore_AReleaseOfKeysNamesNoShares(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	require.NotContains(t, string(f.auditChain.events[2].Payload), `"shares"`)
	require.Equal(t, krt.SchemaVersionCurrent, f.transport.sentTokens[0].SchemaVersion)
	for _, w := range f.transport.sentTokens[0].Wrapped {
		require.Nil(t, w.Share)
	}
}

// A custodian does not choose the key by itself: the destination says,
// under its Evidence, which key it is assembling, and the custodian
// releases its share of that key — when the generation passes its own
// checks, which is what the Share function stands for here.
func TestCoordinateRestore_ReleasesTheShareOfTheKeyTheDestinationIsAssembling(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	f.transport.assembling = d.keyID
	// It says, under the same Evidence, which words of the sentinel's it holds.
	words := []OutboxWord{{Name: "heartbeat.json", SHA256: strings.Repeat("ab", 32)}, {Name: "compromise.json", SHA256: strings.Repeat("cd", 32)}}
	f.transport.words = words
	var asked []ids.KeyID
	var said []Named
	req := validRequest(f)
	req.KeysToRelease = nil
	req.Share = func(named Named) ([]KeyMaterial, error) {
		asked, said = append(asked, named.KeyID), append(said, named)
		return []KeyMaterial{d.material(2)}, nil
	}
	req.OpenFor = func() time.Duration {
		require.Len(t, asked, 1, "what is left of the decision is asked once the share is chosen")
		return 10 * time.Minute
	}
	res, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []ids.KeyID{d.keyID}, asked, "asked once, after the Evidence verified")
	require.Equal(t, []Named{{KeyID: d.keyID, Words: words}}, said, "the custodian is given what the destination named: the key, and the words")

	require.Len(t, f.auditChain.events, 3)
	var verified attestationVerifiedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[1].Payload, &verified))
	require.Equal(t, d.keyID, verified.Assembling, "what the destination said is on the record with its Evidence")
	require.Equal(t, words, verified.Words, "and so are the words it named")
	tok := f.transport.sentTokens[0]
	require.Equal(t, res.TokenID, tok.TokenID)
	require.Equal(t, krt.SchemaVersionShares, tok.SchemaVersion)
	require.Equal(t, d.keyID, tok.Wrapped[0].KeyID)
	plain, err := Suite(tok.Wrapped[0].Suite).Unwrap(PurposeCrossCloudShare, tok.Wrapped[0].Ciphertext, f.transport.recipientPriv, tok.Wrapped[0].AAD)
	require.NoError(t, err)
	require.Equal(t, d.shares[1].Bytes(), plain)
}

// The name is the attested destination's own or the release does not
// happen; and a custodian that does not vouch for the generation releases
// nothing, with the refusal on its record.
func TestCoordinateRestore_RefusesWhenTheNameOrTheShareDoesNotHold(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	other := deal(t, "genome-cccccccccccc-g2-dddddddddddd")
	share := func(m KeyMaterial, err error) func(Named) ([]KeyMaterial, error) {
		return func(Named) ([]KeyMaterial, error) { return []KeyMaterial{m}, err }
	}
	heartbeat := OutboxWord{Name: "heartbeat.json", SHA256: strings.Repeat("ab", 32)}
	report := OutboxWord{Name: "compromise.json", SHA256: strings.Repeat("cd", 32)}
	reword := func(words ...OutboxWord) func(tr *producerBackedTransport) {
		return func(tr *producerBackedTransport) { tr.words, tr.rewordTo = []OutboxWord{heartbeat}, &words }
	}
	spoiled := d.material(2)
	spoiled.Plaintext = append([]byte{}, spoiled.Plaintext...)
	spoiled.Plaintext[len(spoiled.Plaintext)-1] ^= 1
	for name, tc := range map[string]struct {
		tune   func(tr *producerBackedTransport)
		share  func(Named) ([]KeyMaterial, error)
		stage  string
		want   string
		events int // on the record before the refusal: the handshake, and the attestation when it verified
	}{
		"a name changed in transit": {func(tr *producerBackedTransport) { tr.renameTo = other.keyID }, share(other.material(2), nil),
			denialAttestation, "Evidence does not verify", 1},
		"a name added in transit": {func(tr *producerBackedTransport) { tr.assembling, tr.renameTo = "", d.keyID }, share(d.material(2), nil),
			denialAttestation, "Evidence does not verify", 1},
		"a destination that names no key": {func(tr *producerBackedTransport) { tr.assembling = "" }, share(d.material(2), nil),
			denialCustody, "the destination named no key it is assembling", 2},
		// The words of the sentinel's are under the quote as the name is.
		"a word's digest changed in transit": {reword(OutboxWord{Name: heartbeat.Name, SHA256: strings.Repeat("ef", 32)}), share(d.material(2), nil),
			denialAttestation, "Evidence does not verify", 1},
		"a word taken out in transit": {reword(), share(d.material(2), nil),
			denialAttestation, "Evidence does not verify", 1},
		"a word added in transit": {reword(heartbeat, report), share(d.material(2), nil),
			denialAttestation, "Evidence does not verify", 1},
		"a word given another file's name in transit": {reword(OutboxWord{Name: report.Name, SHA256: heartbeat.SHA256}), share(d.material(2), nil),
			denialAttestation, "Evidence does not verify", 1},
		"a digest that is no SHA-256": {func(tr *producerBackedTransport) { tr.words = []OutboxWord{{Name: heartbeat.Name, SHA256: "abc"}} }, share(d.material(2), nil),
			denialAttestation, "are not well formed", 1},
		"a digest of the length of a SHA-256 that is no hex": {func(tr *producerBackedTransport) {
			tr.words = []OutboxWord{{Name: heartbeat.Name, SHA256: strings.Repeat("zz", 32)}}
		}, share(d.material(2), nil),
			denialAttestation, "its digest is not a SHA-256 in lower-case hex", 1},
		"a digest in upper case": {func(tr *producerBackedTransport) {
			tr.words = []OutboxWord{{Name: heartbeat.Name, SHA256: strings.Repeat("AB", 32)}}
		}, share(d.material(2), nil),
			denialAttestation, "its digest is not a SHA-256 in lower-case hex", 1},
		"a file named twice": {func(tr *producerBackedTransport) { tr.words = []OutboxWord{heartbeat, heartbeat} }, share(d.material(2), nil),
			denialAttestation, `the word "heartbeat.json" is named twice`, 1},
		"a word with no file's name": {func(tr *producerBackedTransport) { tr.words = []OutboxWord{{SHA256: heartbeat.SHA256}} }, share(d.material(2), nil),
			denialAttestation, "a file's name of 1 to 128 bytes", 1},
		"a word with a name longer than a file's": {func(tr *producerBackedTransport) {
			tr.words = []OutboxWord{{Name: strings.Repeat("n", 129), SHA256: heartbeat.SHA256}}
		}, share(d.material(2), nil),
			denialAttestation, "a file's name of 1 to 128 bytes", 1},
		"more words than a handshake names": {func(tr *producerBackedTransport) {
			for _, n := range []string{"a", "b", "c", "d", "e"} {
				tr.words = append(tr.words, OutboxWord{Name: n, SHA256: heartbeat.SHA256})
			}
		}, share(d.material(2), nil),
			denialAttestation, "5 words of the sentinel's named; at most 4", 1},
		"words and no key": {func(tr *producerBackedTransport) { tr.assembling = ""; w := []OutboxWord{heartbeat}; tr.rewordTo = &w }, share(d.material(2), nil),
			denialAttestation, "named words of the sentinel's and no key", 1},
		"the custodian does not vouch for the generation": {nil, share(KeyMaterial{}, errors.New("generation 3 is after the sentinel's last word")),
			denialCustody, "generation 3 is after the sentinel's last word", 2},
		"a share of another key than the one named": {nil, share(other.material(2), nil),
			denialCustody, `the destination is assembling key "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb"; share 0 offered is of key "genome-cccccccccccc-g2-dddddddddddd"`, 2},
		"an empty share": {nil, share(KeyMaterial{KeyID: d.keyID, Purpose: krt.PurposeSealingShare, Share: d.material(2).Share}, nil),
			denialCustody, "share 0 offered is empty", 2},
		"a share that does not check": {nil, share(spoiled, nil),
			denialCustody, "does not check against the commitments", 2},
		"a whole key in place of a share": {nil, share(KeyMaterial{KeyID: d.keyID, Purpose: krt.PurposeSealing, Plaintext: d.key}, nil),
			denialCustody, "does not say of which sharing", 2},
	} {
		f := makeFixture(t)
		f.transport.assembling = d.keyID
		if tc.tune != nil {
			tc.tune(f.transport)
		}
		req := validRequest(f)
		req.KeysToRelease, req.Share, req.OpenFor = nil, tc.share, openFor(10*time.Minute)
		res, err := f.coord.CoordinateRestore(context.Background(), req)
		require.ErrorContains(t, err, tc.want, name)
		require.Empty(t, f.transport.sentTokens, "%s: nothing is released", name)
		// None of these is the custodian's word on the generation, said as
		// one (NotVouched): the destination is told nothing.
		require.Empty(t, f.transport.sentRefusals, "%s: nothing is said to the destination", name)
		require.Empty(t, res.RefusalID, name)
		require.Len(t, f.auditChain.events, tc.events+1, name)
		last := f.auditChain.events[len(f.auditChain.events)-1]
		require.Equal(t, audit_event.KindKeyReleaseDenied, last.Kind, name)
		var denied keyReleaseDeniedPayload
		require.NoError(t, json.Unmarshal(last.Payload, &denied))
		require.Equal(t, tc.stage, denied.Stage, name)
		require.Empty(t, denied.RefusalID, name)
	}

	// A request says the keys or how the share is chosen, not both.
	f := makeFixture(t)
	req := validRequest(f)
	req.Share = share(d.material(2), nil)
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "not both")
	require.Empty(t, f.auditChain.events)
	// And the optional fields of the source are held to their form either way.
	req.KeysToRelease, req.SourceMeasurement, req.OpenFor = nil, []byte{1, 2, 3}, openFor(10*time.Minute)
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "SourceMeasurement must be 32, 48 or 64 bytes")
}

// A share is released under a custodian's open decision, and the token
// says how long that decision stays open: milliseconds, counted down,
// under the signature and on the record. With none left no share is
// released, and that is on the record too. A release of keys has no
// decision's life to state.
func TestCoordinateRestore_AShareSaysHowLongItsDecisionStaysOpen(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")

	f := makeFixture(t)
	req := shareRequest(f, d.material(2))
	req.OpenFor = openFor(90*time.Second + 900*time.Millisecond + 900*time.Microsecond)
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	tok := f.transport.sentTokens[0]
	require.EqualValues(t, 90_900, tok.DecisionOpenMillis, "counted down to the whole millisecond")
	require.NoError(t, tok.VerifySignature(f.keyStore))
	tok.DecisionOpenMillis = 900_000
	require.Error(t, tok.VerifySignature(f.keyStore), "what is left of the decision is under the signature")
	var recorded keyReleaseAuthorizedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &recorded))
	require.EqualValues(t, 90_900, recorded.DecisionOpenMillis)

	for name, left := range map[string]time.Duration{"less than a millisecond": 999 * time.Microsecond, "nothing": 0, "less than nothing": -time.Minute} {
		f := makeFixture(t)
		req := shareRequest(f, d.material(2))
		req.OpenFor = openFor(left)
		_, err := f.coord.CoordinateRestore(context.Background(), req)
		require.ErrorContains(t, err, "has run out: no share is released under it", name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%s: %v", name, err)
		require.Empty(t, f.transport.sentTokens, name)
		require.Len(t, f.auditChain.events, 3, name)
		require.Equal(t, audit_event.KindKeyReleaseDenied, f.auditChain.events[2].Kind, name)
		var denied keyReleaseDeniedPayload
		require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &denied))
		require.Equal(t, denialCustody, denied.Stage, name)
	}

	// More than a token may say: nothing is sent.
	f = makeFixture(t)
	req = shareRequest(f, d.material(2))
	req.OpenFor = openFor(25 * time.Hour)
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "a token of shares says at most 86400000")
	require.Empty(t, f.transport.sentTokens)

	// A release of shares says it, and a release of keys does not.
	f = makeFixture(t)
	req = shareRequest(f, d.material(2))
	req.OpenFor = nil
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "OpenFor required")
	req = validRequest(f)
	req.KeysToRelease, req.Share = nil, func(Named) ([]KeyMaterial, error) { return []KeyMaterial{d.material(2)}, nil }
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "OpenFor required")
	req = validRequest(f)
	req.OpenFor = openFor(time.Minute)
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "a release of keys has no decision's life to state")
	require.Empty(t, f.auditChain.events, "refused before anything is recorded")

	// A lineage goes with a release of shares, within what a handshake
	// carries: with a release of keys, or past the bound, nothing is
	// recorded or sent.
	f = makeFixture(t)
	req = validRequest(f)
	req.Lineage = []byte("the lineage of a set of custodians")
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "a lineage is a custodian's, with a release of shares; a release of keys is one authority's")
	req = shareRequest(f, d.material(2))
	req.Lineage = make([]byte, cchr.MaxCustodyLineageBytes+1)
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "a handshake carries at most")
	req.KeysToRelease, req.Share = nil, func(Named) ([]KeyMaterial, error) { return []KeyMaterial{d.material(2)}, nil }
	_, err = f.coord.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "a handshake carries at most")
	require.Empty(t, f.auditChain.events, "refused before anything is recorded")
	require.Empty(t, f.transport.sentHandshakes)

	// A token of keys says nothing of it.
	f = makeFixture(t)
	_, err = f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	require.Zero(t, f.transport.sentTokens[0].DecisionOpenMillis)
	raw, err := json.Marshal(f.transport.sentTokens[0])
	require.NoError(t, err)
	require.NotContains(t, string(raw), "decision_open_ms")
	require.NotContains(t, string(f.auditChain.events[2].Payload), "decision_open_ms")
}

// The challenge that carries the name commits to every part, and is no
// challenge of an earlier kind.
func TestRecipientChallengeV3(t *testing.T) {
	t.Parallel()
	suite := PolicyForThisProcess().Writes()
	pub, nonce := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32)
	const kid = ids.KeyID("genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	hb := OutboxWord{Name: "heartbeat.json", SHA256: strings.Repeat("ab", 32)}
	cr := OutboxWord{Name: "compromise.json", SHA256: strings.Repeat("cd", 32)}
	base := RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{hb})
	require.Len(t, base, 64)
	require.Equal(t, base, RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{hb}))
	require.NotEqual(t, base, RecipientChallengeV3(suite, pub, nonce, "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb", []OutboxWord{hb}), "the name")
	require.NotEqual(t, base, RecipientChallengeV3(suite, pub, bytes.Repeat([]byte{8}, 32), kid, []OutboxWord{hb}), "the nonce")
	require.NotEqual(t, base, RecipientChallengeV3(suite, bytes.Repeat([]byte{6}, 32), nonce, kid, []OutboxWord{hb}), "the key")
	require.NotEqual(t, base, RecipientChallengeV3(suite+"x", pub, nonce, kid, []OutboxWord{hb}), "the suite")
	require.NotEqual(t, RecipientChallengeV2(suite, pub, nonce), RecipientChallengeV3(suite, pub, nonce, "", nil), "an empty name is still another kind of challenge")
	require.NotEqual(t, RecipientChallengeV3(suite, pub, append(nonce, 'a'), "b", nil), RecipientChallengeV3(suite, pub, nonce, "ab", nil), "where a part ends")
	// The words of the sentinel's: each by its name and its digest, in the
	// order named; none is a statement too, and not the absence of one.
	require.NotEqual(t, base, RecipientChallengeV3(suite, pub, nonce, kid, nil), "no word")
	require.NotEqual(t, base, RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{{Name: hb.Name, SHA256: strings.Repeat("ac", 32)}}), "a word's digest")
	require.NotEqual(t, base, RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{{Name: cr.Name, SHA256: hb.SHA256}}), "a word's name")
	require.NotEqual(t, base, RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{hb, cr}), "a word more")
	require.NotEqual(t, RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{hb, cr}), RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{cr, hb}), "the order")
	require.NotEqual(t, RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{{Name: "ab", SHA256: "c"}}), RecipientChallengeV3(suite, pub, nonce, kid, []OutboxWord{{Name: "a", SHA256: "bc"}}), "where a word's name ends")
}

// anotherSharing is a sharing of the same key under the same ID: what a
// re-dealing makes of a generation.
func anotherSharing(t *testing.T, d dealt) dealt {
	t.Helper()
	shares, cm, err := keyshare.Split(d.key, 2, 3, rand.Reader)
	require.NoError(t, err)
	return dealt{keyID: d.keyID, key: d.key, shares: shares, cm: cm}
}

// A custodian may hold a share of more than one sharing of a key — during a
// re-dealing, the one before and the new one (ADR 0042, decision 8) — and
// releases one of each in one release: the token carries each, of its own
// sharing. No more than MaxSharesOfAKey of one key, none of a sharing twice,
// all at the custodian's one place, at least one, and each of the key the
// destination named.
func TestCoordinateRestore_ACustodianReleasesAShareOfEachSharing(t *testing.T) {
	t.Parallel()
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	anew := anotherSharing(t, d)
	for name, req := range map[string]func(f *fixture) CoordinationRequest{
		"named by the caller": func(f *fixture) CoordinationRequest { return shareRequest(f, d.material(2), anew.material(2)) },
		"chosen once the destination named the key": func(f *fixture) CoordinationRequest {
			r := validRequest(f)
			r.KeysToRelease, r.OpenFor = nil, openFor(10*time.Minute)
			r.Share = func(Named) ([]KeyMaterial, error) { return []KeyMaterial{d.material(2), anew.material(2)}, nil }
			return r
		},
	} {
		f := makeFixture(t)
		f.transport.assembling = d.keyID
		_, err := f.coord.CoordinateRestore(context.Background(), req(f))
		require.NoError(t, err, name)
		tok := f.transport.sentTokens[0]
		require.Len(t, tok.Wrapped, 2, name)
		for i, want := range []keyshare.Commitments{d.cm, anew.cm} {
			require.Equal(t, d.keyID, tok.Wrapped[i].KeyID, name)
			require.Equal(t, want.ID(), keyshare.Commitments(tok.Wrapped[i].Share.Commitments).ID(), "%s: entry %d is of its own sharing", name, i)
		}
	}

	more := []KeyMaterial{d.material(2)}
	for range MaxSharesOfAKey {
		more = append(more, anotherSharing(t, d).material(2))
	}
	{
		f := makeFixture(t)
		_, err := f.coord.CoordinateRestore(context.Background(), shareRequest(f, more...))
		require.ErrorContains(t, err, fmt.Sprintf("past %d; a custodian releases no more", MaxSharesOfAKey), "named by the caller, more sharings than a custodian releases")
		require.Empty(t, f.transport.sentTokens)
	}
	other := deal(t, "genome-cccccccccccc-g2-dddddddddddd")
	for name, tc := range map[string]struct {
		shares []KeyMaterial
		want   string
	}{
		"more sharings than a custodian releases": {more, fmt.Sprintf("past %d; a custodian releases no more", MaxSharesOfAKey)},
		"none at all":        {nil, "was offered"},
		"one of another key": {[]KeyMaterial{d.material(2), other.material(2)}, `share 1 offered is of key "genome-cccccccccccc-g2-dddddddddddd"`},
		"one sharing twice":  {[]KeyMaterial{d.material(2), d.material(2)}, "kms.CoordinateRestore: share 1 is a second share of one sharing of key"},
		"two places":         {[]KeyMaterial{d.material(2), anew.material(3)}, "share 1 is of place 3, share 0 of place 2; a custodian releases at its place"},
	} {
		f := makeFixture(t)
		f.transport.assembling = d.keyID
		r := validRequest(f)
		r.KeysToRelease, r.OpenFor = nil, openFor(10*time.Minute)
		r.Share = func(Named) ([]KeyMaterial, error) { return tc.shares, nil }
		_, err := f.coord.CoordinateRestore(context.Background(), r)
		require.ErrorContains(t, err, tc.want, name)
		require.Empty(t, f.transport.sentTokens, "%s: no token", name)
	}
}
