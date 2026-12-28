// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// served stands each machine of a replacement behind a server of its own,
// as its host would answer: a question for a key, what its parcel holds, a
// statement of it, the lineage of its set.
func served(t *testing.T, ms ...*replacer) routed {
	t.Helper()
	out := routed{}
	for _, m := range ms {
		mux := http.NewServeMux()
		mux.HandleFunc("POST "+OfferPath, m.rs.ServeOffer)
		mux.HandleFunc("GET "+ContentsPath, m.rs.ServeContents)
		mux.HandleFunc("GET "+StatementPath, m.rs.ServeStatement)
		mux.HandleFunc("GET "+sentinel.LineagePath, m.rs.ServeLineage)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		u, err := url.Parse(m.named.Endpoint)
		must(t, err)
		out[u.Host] = srv
	}
	return out
}

// routed takes a request to a machine's endpoint, as the policy names it, to
// the server that stands for that machine; a machine with none does not
// answer.
type routed map[string]*httptest.Server

func (rt routed) RoundTrip(req *http.Request) (*http.Response, error) {
	srv, ok := rt[req.URL.Host]
	if !ok {
		return nil, fmt.Errorf("%s does not answer", req.URL.Host)
	}
	target, err := url.Parse(srv.URL)
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host, out.Host = target.Scheme, target.Host, target.Host
	return http.DefaultTransport.RoundTrip(out)
}

// The plan's step 11 over HTTP: custodian three is lost, and the two that
// stay and the first machine of the reserve replace it by their rounds,
// each asking the others at the endpoints the policy gives — for a key,
// for what their parcels hold, for the statements they do not keep —, each
// answering at its own. Any two of the three new shares give the key the
// sentinel sealed.
func TestHTTPCarrier_TheMachinesReplaceACustodianOverHTTP(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)

	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	members := []*replacer{one, two, in}
	carrier := HTTPCarrier{Client: &http.Client{Transport: served(t, members...)}}
	for _, m := range members {
		m.out = carrier
	}
	x.replaced(r, members, gen0.KeyID)
	shares := make([]keyshare.Share, len(members))
	var cm keyshare.Commitments
	for i, m := range members {
		shares[i], cm, err = m.keeper.Share(gen0.KeyID)
		must(t, err)
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		if _, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm); err != nil {
			t.Fatalf("the shares of places %d and %d: %v", pair[0]+1, pair[1]+1, err)
		}
	}
	// How the set came to be, each gives over HTTP as it gives it by hand.
	for _, m := range members {
		got, err := carrier.Lineage(context.Background(), m.named)
		must(t, err)
		want, err := m.rs.Lineage()
		must(t, err)
		if !bytes.Equal(got, want) {
			t.Fatalf("the lineage %s gives over HTTP is not what it gives", m.c.kid)
		}
	}

	// Custodian one is lost, and the second machine of the reserve is to
	// take its place. Asked for a key before it was shown how the set came
	// to be, it answers that it does not know the set yet.
	r2, err := x.pol.Replacement(r.To, 1, 2)
	must(t, err)
	in2 := x.wire(x.reserve[1], 1, nil)
	asker, err := two.rs.c.member(r2, nil)
	must(t, err)
	question, err := asker.Ask(1, "", bytes.Repeat([]byte{9}, statement.NumberSize))
	must(t, err)
	_, err = HTTPCarrier{Client: &http.Client{Transport: served(t, in2)}}.Ask(context.Background(), in2.named, question)
	if err == nil || !strings.Contains(err.Error(), "answered HTTP 409") || !strings.Contains(err.Error(), "does not know the set that re-dealing deals anew") {
		t.Fatalf("a question to a machine that does not know the set yet: %v", err)
	}
	_ = results
}

// What a machine refuses to answer, and how: a request of another method,
// a re-dealing or a statement named by no digest, a parcel or a statement
// it has none of, a question longer than a statement, one it does not take,
// one of a re-dealing it takes no part in, and one of a set it does not
// know yet; and that it answers a question of another re-dealing of the
// set to it, into another place. And what the carrier does not read: an
// answer past the length it was given, and a refusal past its bound.
func TestHTTPCarrier_WhatIsRefusedAndWhatIsNotRead(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	x.next(ks, 1, "weights v1")
	tend(t, ks...)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	x.round(one, r)
	srv := served(t, one, in)
	at := func(m *replacer) string { return srv[strings.TrimPrefix(m.named.Endpoint, "https://")].URL }
	status := func(method, base, path string, body []byte) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, bytes.NewReader(body))
		must(t, err)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		said, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(said)
	}
	digest := strings.Repeat("ab", 32)
	// The paths are asked by their names on the wire: machines of different
	// builds ask each other there.
	const offer, parcel, statementOf, lineage = "/v1/custody/offer", "/v1/custody/parcel", "/v1/custody/parcel/statement", "/v1/custody/lineage"
	contents := parcel + "?redealing=" + r.ID()
	member, err := one.rs.c.member(r, nil)
	must(t, err)
	question, err := member.Ask(3, "", bytes.Repeat([]byte{7}, statement.NumberSize))
	must(t, err)
	// Two more questions custodian three asks, each of the replacement of
	// custodian two: by the same machine of the reserve, which takes part in
	// it as well (ADR 0042, decision 8: of the re-dealings that leave
	// different holders out, a holder accepts the openings of one side, and
	// the machine that comes in follows); and by the machine after it in the
	// reserve, whose new set it is no member of.
	ask := func(place, rank uint32, n byte) []byte {
		t.Helper()
		of, err := x.pol.Replacement(x.pol.Set(), place, rank)
		must(t, err)
		asker, err := three.rs.c.member(of, nil)
		must(t, err)
		q, err := asker.Ask(place, "", bytes.Repeat([]byte{n}, statement.NumberSize))
		must(t, err)
		return q
	}
	another, notIn := ask(2, 1, 8), ask(2, 2, 9)
	// The machine of the reserve keeps the replacement to place three once
	// it has answered its asker.
	if code, said := status(http.MethodPost, at(in), offer, question); code != http.StatusOK {
		t.Fatalf("a question for a key: HTTP %d %s", code, said)
	}
	if code, said := status(http.MethodGet, at(one), lineage, nil); code != http.StatusOK || !strings.Contains(said, `"steps"`) {
		t.Fatalf("how the set came to be: HTTP %d %s", code, said)
	}
	for name, c := range map[string]struct {
		method, base, path string
		body               []byte
		code               int
		says               string
	}{
		"the contents asked for by a post":                  {http.MethodPost, at(one), contents, nil, http.StatusMethodNotAllowed, ""},
		"the contents of a re-dealing of no digest":         {http.MethodGet, at(one), parcel + "?redealing=nine", nil, http.StatusBadRequest, "redealing names no digest"},
		"the contents of a parcel it has none of":           {http.MethodGet, at(in), contents, nil, http.StatusNotFound, "has no parcel of that re-dealing"},
		"a statement of no digest":                          {http.MethodGet, at(one), statementOf + "?redealing=" + r.ID() + "&digest=nine", nil, http.StatusBadRequest, "digest names no digest"},
		"a statement its parcel holds none of":              {http.MethodGet, at(one), statementOf + "?redealing=" + r.ID() + "&digest=" + digest, nil, http.StatusNotFound, "holds no statement of that digest"},
		"a question longer than a statement":                {http.MethodPost, at(in), offer, bytes.Repeat([]byte{' '}, statement.MaxBytes+1), http.StatusRequestEntityTooLarge, "a question is at most"},
		"what is no question":                               {http.MethodPost, at(in), offer, []byte("{"), http.StatusForbidden, ""},
		"a question of a re-dealing it takes no part in":    {http.MethodPost, at(in), offer, notIn, http.StatusNotFound, "the set it deals to has no reserve-1"},
		"a question of another re-dealing of the set to it": {http.MethodPost, at(in), offer, another, http.StatusOK, `"schema":"vault-genome/custody-offer/v1"`},
	} {
		code, said := status(c.method, c.base, c.path, c.body)
		if code != c.code || !strings.Contains(said, c.says) {
			t.Errorf("%s: HTTP %d %q; want %d and %q", name, code, said, c.code, c.says)
		}
	}

	// What this machine cannot do for a reason of its own is no question that is
	// wrong: it is answered as this machine's fault, and whoever keeps its log
	// is told. Of a question that is not taken nobody is.
	fresh := func(n byte) []byte {
		t.Helper()
		q, err := member.Ask(3, "", bytes.Repeat([]byte{n}, statement.NumberSize))
		must(t, err)
		return q
	}
	offered, err := filepath.Glob(filepath.Join(in.dir, "*", "offer-001.json"))
	must(t, err)
	if len(offered) != 1 {
		t.Fatalf("the keys it holds offered custodian one: %q", offered)
	}
	key, err := os.ReadFile(offered[0])
	must(t, err)
	altered := func(n byte, change func(*statement.Question)) []byte {
		t.Helper()
		q, err := statement.PeekQuestion(fresh(n))
		must(t, err)
		change(&q)
		raw, err := statement.EncodeQuestion(q)
		must(t, err)
		return raw
	}
	notTaken := map[string]struct {
		question []byte
		says     string
	}{
		"what is no question":                    {[]byte("{"), "statement: "},
		"a question whether it is there":         {altered(15, func(q *statement.Question) { q.About, q.Redealing = statement.AboutHere, nil }), "the question names no re-dealing"},
		"a question that its asker did not sign": {altered(16, func(q *statement.Question) { q.Signature[0] ^= 1 }), "the question's signature does not verify under the key of"},
	}
	was, told := in.rs.c, []string(nil)
	for name, tc := range map[string]struct {
		breaks func(c *Replacing)
		number byte
		says   string
	}{
		"its TEE makes no report": {func(c *Replacing) { c.Chip = noReport{c.Chip} }, 11, "the chip makes no report"},
		"its key does not sign": {func(c *Replacing) {
			c.Sign = func([]byte) ([]byte, error) { return nil, errors.New("the key does not sign") }
		}, 12, "the key does not sign"},
		"the key it offered does not read": {func(*Replacing) { must(t, os.WriteFile(offered[0], []byte("{"), 0o600)) }, 14, "kept: "},
	} {
		in.rs.c, told = was, nil
		must(t, os.WriteFile(offered[0], key, 0o600))
		tc.breaks(&in.rs.c)
		in.rs.c.Unserved = func(what string, err error) { told = append(told, what+": "+err.Error()) }
		code, said := status(http.MethodPost, at(in), offer, fresh(tc.number))
		if code != http.StatusInternalServerError || strings.TrimSpace(said) != errUnserved.Error() {
			t.Errorf("%s: HTTP %d %q; want 500 and %q", name, code, said, errUnserved)
		}
		if len(told) != 1 || !strings.HasPrefix(told[0], "its offer in a re-dealing: ") || !strings.Contains(told[0], tc.says) {
			t.Errorf("%s: whoever keeps its log is told %q", name, told)
		}
		if code, said := status(http.MethodPost, at(in), offer, notIn); code != http.StatusNotFound || len(told) != 1 {
			t.Errorf("%s: a question of a re-dealing that it takes no part in: HTTP %d %q, and its log is told %q", name, code, said, told)
		}
		for what, q := range notTaken {
			if code, said := status(http.MethodPost, at(in), offer, q.question); code != http.StatusForbidden || !strings.Contains(said, q.says) || len(told) != 1 {
				t.Errorf("%s: %s: HTTP %d %q, and its log is told %q", name, what, code, said, told)
			}
		}
	}
	in.rs.c = was
	must(t, os.WriteFile(offered[0], key, 0o600))
	if code, said := status(http.MethodPost, at(in), offer, fresh(13)); code != http.StatusOK {
		t.Errorf("once nothing is wrong with it: HTTP %d %q", code, said)
	}

	// The carrier reads no answer past the length it was given, and no
	// refusal past its bound.
	long := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Query().Get("digest") == digest:
			http.Error(w, strings.Repeat("no ", 1000), http.StatusTeapot)
		case r.Method == http.MethodPost:
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, statement.MaxBytes+1))
		case r.URL.Path == sentinel.LineagePath:
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, sentinel.MaxLineageBytes+1))
		default:
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, 101))
		}
	}))
	t.Cleanup(long.Close)
	far := Custodian{SigningKeyID: "far", Endpoint: long.URL}
	var c HTTPCarrier
	if _, err := c.Contents(context.Background(), far, r.ID(), 100); err == nil || !strings.Contains(err.Error(), "is longer than 100 bytes, the most it may take") {
		t.Errorf("contents past the length given: %v", err)
	}
	if raw, err := c.Contents(context.Background(), far, r.ID(), 101); err != nil || len(raw) != 101 {
		t.Errorf("contents of the length given: %d bytes, %v", len(raw), err)
	}
	_, err = c.Statement(context.Background(), far, r.ID(), digest, 100)
	if _, said, ok := strings.Cut(fmt.Sprint(err), "answered HTTP 418: "); !ok || len(said) > maxRefusal || !strings.HasPrefix(said, "no no") {
		t.Errorf("a refusal, read to its bound of %d bytes: %d said, %v", maxRefusal, len(said), err)
	}
	if _, err := c.Ask(context.Background(), far, question); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("is longer than %d bytes", statement.MaxBytes)) {
		t.Errorf("an offer longer than a statement: %v", err)
	}
	if _, err := c.Lineage(context.Background(), far); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("is longer than %d bytes", sentinel.MaxLineageBytes)) {
		t.Errorf("a lineage longer than one is: %v", err)
	}

	// A handler that is put where any method reaches it still answers only
	// its own.
	for name, h := range map[string]struct {
		serve  http.HandlerFunc
		method string
	}{
		"a question that is got":   {in.rs.ServeOffer, http.MethodGet},
		"contents that are posted": {one.rs.ServeContents, http.MethodPost},
		"a statement that is put":  {one.rs.ServeStatement, http.MethodPut},
		"a lineage that is posted": {one.rs.ServeLineage, http.MethodPost},
	} {
		w := httptest.NewRecorder()
		h.serve(w, httptest.NewRequest(h.method, "/", nil))
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") == "" {
			t.Errorf("%s: HTTP %d, Allow %q", name, w.Code, w.Header().Get("Allow"))
		}
	}
	_ = results
}

// noReport is a chip that makes no report.
type noReport struct{ tee.Producer }

func (noReport) Quote(tee.Nonce) (tee.Evidence, error) {
	return nil, errors.New("the chip makes no report")
}

// What the rules of a re-dealing have a machine answer to a question that is
// its asker's is no fault of the machine's: each is known by its error, also
// where it is wrapped, and nothing else is.
func TestByTheRules(t *testing.T) {
	for _, rule := range []error{ErrNotShown, ErrNoMember, replace.ErrElsewhere, replace.ErrOtherSide, kept.ErrSpent, kept.ErrMostOffered} {
		if !byTheRules(rule) || !byTheRules(fmt.Errorf("asked a key: %w", rule)) {
			t.Errorf("%v is told as a fault of the machine asked", rule)
		}
	}
	for _, fault := range []error{errors.New("the disk is full"), kept.ErrNotOffered, replace.ErrStopped} {
		if byTheRules(fault) {
			t.Errorf("%v is told as what the rules have", fault)
		}
	}
}

// Whoever is refused is told why, and nothing of where this machine keeps its
// files.
func TestRefuse_LeavesOutWhatIsForThisMachineAlone(t *testing.T) {
	w := httptest.NewRecorder()
	refuse(w, http.StatusForbidden, fmt.Errorf("the report is not proved: %w", shared_errors.Aside(errors.New("the chip's maker does not answer"), "; and the one in /var/lib/vault/"+strings.Repeat("x", 2*maxRefusal)+" is not taken")))
	if got := w.Body.String(); w.Code != http.StatusForbidden || got != "the report is not proved: the chip's maker does not answer\n" {
		t.Errorf("%d: %q", w.Code, got)
	}

	// One that is too long is told by how it begins and how it ends.
	w = httptest.NewRecorder()
	refuse(w, http.StatusForbidden, errors.New("the report is not proved: "+strings.Repeat("x", 600)+": no memory left"))
	if said := strings.TrimSuffix(w.Body.String(), "\n"); len(said) != 512 || !strings.HasPrefix(said, "the report is not proved: x") || !strings.HasSuffix(said, "x: no memory left") {
		t.Errorf("%d bytes: %q", len(said), said)
	}
}
