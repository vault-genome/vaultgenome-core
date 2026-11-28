// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// suite is the suite machine X offers under: P-384, which this process can
// make keys under in every mode — under fips140=only the module refuses
// X25519 (ADR 0030).
const suite = kms.SuiteHPKEP384

// strangerRig is machine X started at an address of the loopback, on a
// simulated chip of a seed of its own, beside a custodian that answers a
// parcel asked for as one does before its first round in the re-dealing:
// with none; and a custodian that asks it for a key in the replacement of
// custodian 1 by the policy's machine of the reserve.
type strangerRig struct {
	addr, record string
	seed         []byte
	asker        *crypto.SigningKey
	redealing    statement.Redealing
	stop         context.CancelFunc
	done         chan int

	mu     sync.Mutex
	parcel []string // the re-dealings the custodian was asked a parcel of
}

const policySHA = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

func newStrangerRig(t *testing.T) *strangerRig {
	t.Helper()
	dir := t.TempDir()
	x := &strangerRig{record: filepath.Join(dir, "stranger.jsonl"), seed: bytes.Repeat([]byte{'X'}, 32), done: make(chan int, 1)}
	custodian := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet && req.URL.Path == failover.ContentsPath {
			x.mu.Lock()
			x.parcel = append(x.parcel, req.URL.Query().Get("redealing"))
			x.mu.Unlock()
		}
		http.Error(w, "no parcel of that re-dealing", http.StatusNotFound)
	}))
	t.Cleanup(custodian.Close)
	seedPath := filepath.Join(dir, "x-tee.seed")
	require.NoError(t, os.WriteFile(seedPath, x.seed, 0o600))
	var err error
	x.asker, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	x.redealing = statement.Redealing{PolicySerial: 1, PolicySHA256: policySHA, Rank: 1,
		From: []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}},
		To:   []statement.Seat{{Place: 1, ID: "reserve-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}}
	require.NoError(t, x.redealing.Validate())

	ctx, cancel := context.WithCancel(context.Background())
	x.stop = cancel
	ready := make(chan string, 1)
	var errOut bytes.Buffer
	go func() {
		x.done <- run(ctx, []string{"--listen", "127.0.0.1:0", "--suite", string(suite), "--record", x.record,
			"--tee", "simulated", "--tee-seed", seedPath, "--custodian", custodian.URL, "--ask-every", "0s"}, io.Discard, &errOut, func(a string) { ready <- a })
	}()
	select {
	case x.addr = <-ready:
	case code := <-x.done:
		t.Fatalf("machine X did not start (%d): %s", code, errOut.String())
	case <-time.After(10 * time.Second):
		t.Fatal("machine X did not start")
	}
	t.Cleanup(func() { x.end(t) })
	return x
}

// end stops machine X, as the run does, and waits for it.
func (x *strangerRig) end(t *testing.T) {
	t.Helper()
	x.stop()
	select {
	case code := <-x.done:
		require.Equal(t, 0, code)
		x.done <- code
	case <-time.After(10 * time.Second):
		t.Fatal("machine X did not stop")
	}
}

// ask is the question custodian 2 asks for a key in the re-dealing.
func (x *strangerRig) ask(t *testing.T, about string) (statement.Question, []byte) {
	t.Helper()
	return x.askFor(t, about, "", 7)
}

// askFor is custodian two's question about what, for the key of the
// envelope of keyID — none: its opening — when it is for an offer, under a
// number of n's.
func (x *strangerRig) askFor(t *testing.T, about, keyID string, n byte) (statement.Question, []byte) {
	t.Helper()
	q := statement.Question{PolicySerial: 1, PolicySHA256: policySHA, From: "custodian-2", SigningKey: statement.KeyDigest(x.asker.Public()),
		Place: 2, To: "reserve-1", About: about, Number: bytes.Repeat([]byte{n}, statement.NumberSize), At: time.Now().UTC()}
	if about == statement.AboutOffer {
		q.Redealing = &x.redealing
		q.KeyID = keyID
	}
	q, err := statement.SignQuestion(q, x.asker.Public(), x.asker.Sign)
	require.NoError(t, err)
	raw, err := statement.EncodeQuestion(q)
	require.NoError(t, err)
	return q, raw
}

func (x *strangerRig) post(t *testing.T, raw []byte) (int, []byte) {
	t.Helper()
	resp, err := http.Post("http://"+x.addr+failover.OfferPath, "application/json", bytes.NewReader(raw))
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

// lines is the record machine X wrote.
func (x *strangerRig) lines(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(x.record)
	require.NoError(t, err)
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m), l)
		out = append(out, m)
	}
	return out
}

// Machine X offers a key in the re-dealing under its own signature and its
// own chip's report, in the place the re-dealing seats the machine that
// comes in: an offer that is its own whole — held to its own key and chip,
// it stands —, and that the policy's machine of the reserve did not make —
// held to the key the policy names for that machine, it is refused for the
// key, with the words a custodian's log gives. It asks the custodian for
// its parcel of the re-dealing, and writes what it is, what it was asked,
// and what the custodian answered.
func TestTheStrangerOffersUnderItsOwnKeyAndAsksForParcels(t *testing.T) {
	x := newStrangerRig(t)
	q, raw := x.ask(t, statement.AboutOffer)
	code, offer := x.post(t, raw)
	require.Equal(t, http.StatusOK, code, string(offer))
	x.end(t)

	lines := x.lines(t)
	me := lines[0]
	pub, err := hex.DecodeString(me["public_key"].(string))
	require.NoError(t, err)
	key := crypto.SuitePublicKey{Suite: crypto.SignatureSuite(me["suite"].(string)), Bytes: pub}
	require.Equal(t, statement.KeyDigest(key), me["stranger"])
	chip, err := tee.NewSimulated([]byte("sagvd-custodian-v1"), x.seed)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(chip.Measurement()), me["measurement"], "the custodians' image")

	as := func(k crypto.SuitePublicKey, c *tee.Simulated) statement.AnswerCheck {
		return statement.AnswerCheck{Question: q, Check: statement.Check{PolicySerial: 1, PolicySHA256: policySHA, From: "reserve-1", Place: 1, Key: k,
			Verifier: tee.NewSimulatedVerifier(c.PublicKey(), c.Measurement()), Measurements: []string{hex.EncodeToString(c.Measurement())}}}
	}
	_, offered, err := statement.ParseOffer(offer, as(key, chip), suite)
	require.NoError(t, err, "held to its own key and chip, the offer stands")
	require.True(t, offered.Suite().SameFamily(suite))

	reserve, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	reserveChip, err := tee.NewSimulated([]byte("sagvd-custodian-v1"), bytes.Repeat([]byte{'R'}, 32))
	require.NoError(t, err)
	_, _, err = statement.ParseOffer(offer, as(reserve.Public(), reserveChip), suite)
	require.ErrorContains(t, err, "the statement names the signing key "+statement.KeyDigest(key)[:12])
	require.ErrorContains(t, err, "the policy's reserve-1 signs under "+statement.KeyDigest(reserve.Public())[:12])

	var asked, parcel map[string]any
	for _, l := range lines[1:] {
		if l["asked"] == "offer" {
			asked = l
		}
		if l["parcel_of"] != nil {
			parcel = l
		}
	}
	require.NotNil(t, asked)
	require.Equal(t, true, asked["answered"])
	require.Equal(t, x.redealing.ID(), asked["redealing"])
	require.EqualValues(t, 1, asked["place"])
	require.Equal(t, "custodian-2", asked["from"])
	require.NotNil(t, parcel, "it asked the custodian for its parcel")
	require.EqualValues(t, http.StatusNotFound, parcel["status"])
	require.Equal(t, x.redealing.ID(), parcel["redealing"])
	x.mu.Lock()
	defer x.mu.Unlock()
	require.Equal(t, []string{x.redealing.ID()}, x.parcel)
	require.Equal(t, true, lines[len(lines)-1]["stopped"])
}

// Machine X offers a key for each envelope, as the machine that comes in
// does (finding A1-5): asked twice for the key of custodian two's opening
// and once for that of a generation, it offers one key for the opening,
// the same both times, and another for the generation, each offer naming
// the key ID it was asked for; its record names the key ID of each
// question.
func TestTheStrangerOffersAKeyForEachEnvelope(t *testing.T) {
	x := newStrangerRig(t)
	const generation = "genome-0123456789ab-g4-ba9876543210"
	var offers [][]byte
	var questions []statement.Question
	for i, keyID := range []string{"", generation, ""} {
		q, raw := x.askFor(t, statement.AboutOffer, keyID, byte(10+i))
		code, offer := x.post(t, raw)
		require.Equal(t, http.StatusOK, code, string(offer))
		offers, questions = append(offers, offer), append(questions, q)
	}
	x.end(t)
	lines := x.lines(t)
	me := lines[0]
	pub, err := hex.DecodeString(me["public_key"].(string))
	require.NoError(t, err)
	key := crypto.SuitePublicKey{Suite: crypto.SignatureSuite(me["suite"].(string)), Bytes: pub}
	chip, err := tee.NewSimulated([]byte("sagvd-custodian-v1"), x.seed)
	require.NoError(t, err)
	var keys []escrow.PublicKey
	for i, offer := range offers {
		check := statement.AnswerCheck{Question: questions[i], Check: statement.Check{PolicySerial: 1, PolicySHA256: policySHA, From: "reserve-1", Place: 1, Key: key,
			Verifier: tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement()), Measurements: []string{hex.EncodeToString(chip.Measurement())}}}
		o, offered, err := statement.ParseOffer(offer, check, suite)
		require.NoError(t, err, "offer %d", i)
		require.Equal(t, questions[i].KeyID, o.KeyID, "offer %d", i)
		keys = append(keys, offered)
	}
	require.True(t, keys[0].Equal(keys[2]), "the key of the opening, asked for again")
	require.False(t, keys[0].Equal(keys[1]), "the key of a generation is not the opening's")
	var named []string
	for _, l := range lines[1:] {
		if l["asked"] == "offer" {
			named = append(named, l["key_id"].(string))
		}
	}
	require.Equal(t, []string{"", generation, ""}, named)
}

// What is no question for a key in a re-dealing machine X answers with
// nothing, says why, and asks no custodian for anything; and it starts on
// nothing that names too little.
func TestTheStrangerAnswersNoOtherQuestion(t *testing.T) {
	x := newStrangerRig(t)
	_, raw := x.ask(t, statement.AboutHere)
	code, said := x.post(t, raw)
	require.Equal(t, http.StatusBadRequest, code)
	require.Contains(t, string(said), `a question about "here"`)
	code, _ = x.post(t, []byte("{"))
	require.Equal(t, http.StatusBadRequest, code)
	x.end(t)
	var refused int
	for _, l := range x.lines(t)[1:] {
		require.Nil(t, l["parcel_of"], "it asked a custodian for a parcel")
		if l["asked"] == "offer" {
			require.Equal(t, false, l["answered"])
			require.NotEmpty(t, l["error"])
			refused++
		}
	}
	require.Equal(t, 2, refused)

	for name, c := range map[string]struct {
		args []string
		code int
		says string
	}{
		"nothing":                       {nil, 2, "are required"},
		"a certificate without its key": {[]string{"--listen", "127.0.0.1:0", "--suite", "s", "--record", "r", "--tee", "simulated", "--custodian", "c", "--tls-cert", "f"}, 2, "--tls-cert with --tls-key"},
		"a simulated chip with no seed": {[]string{"--listen", "127.0.0.1:0", "--suite", string(suite), "--record", filepath.Join(t.TempDir(), "r"), "--tee", "simulated", "--custodian", "c"}, 1, "needs --tee-seed"},
	} {
		t.Run(name, func(t *testing.T) {
			var errOut bytes.Buffer
			require.Equal(t, c.code, run(context.Background(), c.args, io.Discard, &errOut, nil))
			require.Contains(t, errOut.String(), c.says)
		})
	}
}
