// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command stranger is machine X of the authority-quorum kit's run of a
// machine no policy names (vg-mode=replace-stranger; stranger.sh): a
// machine with a signing key it makes when it starts and a chip of its
// own, on the custodians' image, which stands where the custodians ask the
// policy's machine of the reserve, while that machine is not reached there,
// and poses as it. Asked for a key in a re-dealing, it offers one under its
// own signature and its chip's report, in the place the re-dealing seats
// the machine that comes in; and it asks each custodian for its parcel of
// that re-dealing, as the machine that comes in does. No program of the
// product does either: a host whose key no policy names takes part in none
// of its re-dealings (failover.NewReplacements).
//
// It writes, a line each, what it is — the digest of its signing key, as a
// statement names its own, and its chip —, every question it was asked and
// what it answered, and what each custodian answered it. It runs until it
// is told to stop (SIGTERM, SIGINT).
//
//	stranger --listen ADDR --suite SUITE --custodian URL [--custodian URL]...
//	         --record FILE --tee gcp-sev-snp
//	stranger ... --tee simulated --tee-seed FILE [--workload-descriptor D]
//	stranger ... [--tls-cert FILE --tls-key FILE] [--ca FILE]
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// parcelBytes bounds what is kept of a custodian's answer to a parcel asked
// for: what was given is in it, or that nothing was.
const parcelBytes = 4096

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil))
}

type endpoints []string

func (e *endpoints) String() string     { return strings.Join(*e, ",") }
func (e *endpoints) Set(s string) error { *e = append(*e, s); return nil }

// run serves until ctx ends. ready, when it is given, is told the address
// it listens at once it does.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, ready func(addr string)) int {
	fs := flag.NewFlagSet("stranger", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "", "where to answer: the address the custodians reach the machine of the reserve at, by the path (required)")
	suite := fs.String("suite", "", "the KEM suite of the key it offers: that of the reserve's escrow key in the policy (required)")
	record := fs.String("record", "", "the file it writes what it is, was asked and was answered to, a JSON line each (required)")
	kind := fs.String("tee", "", "this chip: gcp-sev-snp, or simulated (required)")
	teeSeed := fs.String("tee-seed", "", "simulated only: the 32-byte seed file that signs its reports")
	descriptor := fs.String("workload-descriptor", "sagvd-custodian-v1", "simulated only: the descriptor hashed into its measurement — the custodians' own")
	cert := fs.String("tls-cert", "", "the certificate it answers under, with --tls-key; without both it answers without TLS")
	key := fs.String("tls-key", "", "the key of that certificate")
	ca := fs.String("ca", "", "the certificates it verifies the custodians' endpoints under, when they answer under TLS")
	every := fs.Duration("ask-every", 2*time.Second, "how often, at the most, it asks the custodians for their parcels of one re-dealing")
	var custodians endpoints
	fs.Var(&custodians, "custodian", "the endpoint of a custodian, as the policy gives it; again for each (one at least)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *listen == "" || *suite == "" || *record == "" || *kind == "" || len(custodians) == 0 || fs.NArg() != 0 || (*cert == "") != (*key == "") {
		fmt.Fprintln(stderr, "stranger: --listen, --suite, --record, --tee and a --custodian are required, --tls-cert with --tls-key, and nothing else")
		return 2
	}
	x, err := newStranger(*kind, *teeSeed, *descriptor, kms.Suite(*suite), custodians, *ca, *every, *record)
	if err != nil {
		fmt.Fprintln(stderr, "stranger:", err)
		return 1
	}
	defer x.close()
	srv := &http.Server{Handler: x.mux(), ReadHeaderTimeout: 5 * time.Second}
	if *cert != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			fmt.Fprintln(stderr, "stranger: the certificate it answers under:", err)
			return 1
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "stranger:", err)
		return 1
	}
	x.note(map[string]any{"listening": ln.Addr().String(), "tls": *cert != ""})
	fmt.Fprintf(stdout, "machine X: signing key %s, chip %s, at %s\n", x.digest, x.kind, ln.Addr())
	if ready != nil {
		ready(ln.Addr().String())
	}
	served := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil {
			served <- srv.ServeTLS(ln, "", "")
		} else {
			served <- srv.Serve(ln)
		}
	}()
	select {
	case <-ctx.Done():
	case err := <-served:
		fmt.Fprintln(stderr, "stranger:", err)
		return 1
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shut)
	x.wait()
	x.note(map[string]any{"stopped": true})
	return 0
}

// stranger is machine X: its keys, its chip, and the custodians it asks.
// It offers a key for each envelope as the machine that comes in does —
// for each asker and each generation, and for each asker's opening —,
// made under suite when first asked for.
type stranger struct {
	signing  *crypto.SigningKey
	digest   string
	suite    kms.Suite
	offered  map[offeredFor]*escrow.PrivateKey
	producer tee.Producer
	kind     tee.Provider
	client   *http.Client
	asks     []string
	every    time.Duration

	mu      sync.Mutex
	out     *os.File
	lastAsk map[string]time.Time
	asking  sync.WaitGroup
}

func newStranger(kind, seedPath, descriptor string, suite kms.Suite, custodians []string, caPath string, every time.Duration, record string) (*stranger, error) {
	provider, p, err := producer(kind, seedPath, descriptor)
	if err != nil {
		return nil, err
	}
	signing, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	if err != nil {
		return nil, err
	}
	// A key is made under the suite before anything is heard: a suite this
	// process cannot make keys under stops it here.
	probe, err := escrow.GenerateKey(suite)
	if err != nil {
		return nil, fmt.Errorf("--suite %s: %w", suite, err)
	}
	probe.Clear()
	transport := &http.Transport{}
	if caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--ca %s: no certificate in it", caPath)
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	}
	out, err := os.OpenFile(record, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	x := &stranger{signing: signing, digest: statement.KeyDigest(signing.Public()), suite: suite, offered: map[offeredFor]*escrow.PrivateKey{}, producer: p, kind: provider,
		client: &http.Client{Timeout: 5 * time.Second, Transport: transport}, asks: custodians, every: every, out: out, lastAsk: map[string]time.Time{}}
	me := map[string]any{"stranger": x.digest, "public_key": hex.EncodeToString(signing.Public().Bytes), "suite": string(signing.Public().Suite),
		"kind": string(provider), "custodians": custodians}
	if s, ok := p.(*tee.Simulated); ok {
		me["measurement"] = hex.EncodeToString(s.Measurement())
	}
	x.note(me)
	return x, nil
}

// producer is this chip.
func producer(kind, seedPath, descriptor string) (tee.Provider, tee.Producer, error) {
	provider, err := tee.ParseProvider(kind)
	if err != nil {
		return "", nil, fmt.Errorf("--tee: %w", err)
	}
	switch provider {
	case tee.ProviderGCPSEVSNP:
		p, err := tee.NewGCPSEVProducer(tee.GCPSEVProducerConfig{})
		return provider, p, err
	case tee.ProviderSimulated:
		if seedPath == "" {
			return "", nil, errors.New("--tee simulated needs --tee-seed")
		}
		seed, err := os.ReadFile(seedPath)
		if err != nil {
			return "", nil, err
		}
		p, err := tee.NewSimulated([]byte(descriptor), seed)
		return provider, p, err
	}
	return "", nil, fmt.Errorf("--tee %s: gcp-sev-snp or simulated", kind)
}

func (x *stranger) mux() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("POST "+failover.OfferPath, x.offer)
	return m
}

// offer answers a question for a key in a re-dealing, as the machine that
// comes in would — under its own key and chip —, and asks the custodians
// for their parcels of that re-dealing.
func (x *stranger) offer(w http.ResponseWriter, req *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(req.Body, statement.MaxBytes+1))
	if err == nil && len(raw) > statement.MaxBytes {
		err = fmt.Errorf("a question of more than %d bytes", statement.MaxBytes)
	}
	var q statement.Question
	if err == nil {
		q, err = statement.PeekQuestion(raw)
	}
	if err == nil && (q.About != statement.AboutOffer || q.Redealing == nil) {
		err = fmt.Errorf("a question about %q, and none for a key in a re-dealing", q.About)
	}
	var seat statement.Seat
	if err == nil {
		var ok bool
		if seat, ok = q.Redealing.Comes(); !ok {
			err = errors.New("the re-dealing seats no machine that comes in")
		}
	}
	var (
		answer []byte
		key    *escrow.PrivateKey
	)
	if err == nil {
		key, err = x.keyFor(q.From, q.KeyID)
	}
	if err == nil {
		maker := statement.Maker{Place: seat.Place, Key: x.signing.Public(), Sign: x.signing.Sign, Producer: x.producer, Kind: x.kind}
		answer, err = maker.AnswerOffer(q, key.PublicKey(), time.Now().UTC())
	}
	asked := map[string]any{"asked": "offer", "from": q.From, "to": q.To, "key_id": q.KeyID, "answered": err == nil}
	if q.Redealing != nil {
		asked["redealing"] = q.Redealing.ID()
		asked["place"] = seat.Place
	}
	if err != nil {
		asked["error"] = err.Error()
		x.note(asked)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	x.note(asked)
	_, _ = w.Write(answer)
	x.parcels(q.Redealing.ID())
}

// offeredFor names a key the stranger offers: to the asker, for the
// generation of keyID or, for none, for its opening.
type offeredFor struct{ asker, keyID string }

// keyFor is the key the stranger offers the asker for the generation of
// keyID — for none, for its opening —, made when first asked for.
func (x *stranger) keyFor(asker, keyID string) (*escrow.PrivateKey, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	at := offeredFor{asker, keyID}
	if k, ok := x.offered[at]; ok {
		return k, nil
	}
	k, err := escrow.GenerateKey(x.suite)
	if err != nil {
		return nil, err
	}
	x.offered[at] = k
	return k, nil
}

// parcels asks each custodian, at the most once in a while for one
// re-dealing, for its parcel of it — after the answer has gone.
func (x *stranger) parcels(redealing string) {
	x.mu.Lock()
	if time.Since(x.lastAsk[redealing]) < x.every {
		x.mu.Unlock()
		return
	}
	x.lastAsk[redealing] = time.Now()
	x.asking.Add(1)
	x.mu.Unlock()
	go func() {
		defer x.asking.Done()
		for _, endpoint := range x.asks {
			got := map[string]any{"parcel_of": endpoint, "redealing": redealing}
			resp, err := x.client.Get(strings.TrimRight(endpoint, "/") + failover.ContentsPath + "?" + url.Values{"redealing": {redealing}}.Encode())
			if err != nil {
				got["error"] = err.Error()
				x.note(got)
				continue
			}
			said, _ := io.ReadAll(io.LimitReader(resp.Body, parcelBytes))
			_ = resp.Body.Close()
			got["status"] = resp.StatusCode
			got["body"] = string(bytes.TrimSpace(said))
			x.note(got)
		}
	}()
}

// note writes one line of the record, with the time.
func (x *stranger) note(line map[string]any) {
	line["at"] = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.Marshal(line)
	if err != nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.out != nil {
		_, _ = x.out.Write(append(raw, '\n'))
	}
}

// wait is until every parcel asked for has been answered.
func (x *stranger) wait() { x.asking.Wait() }

func (x *stranger) close() {
	x.wait()
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.out != nil {
		_ = x.out.Close()
		x.out = nil
	}
}
