// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// Moving a model (ADR 0039, the planned move). The holder of the stop signs an
// order on their computer: this server, this sealed model, that server, and
// the pin that server must show. This server carries it out itself: it asks
// that server's chip with a challenge of its own and verifies the answer here,
// so a move does not rest on the console's word about the target; it wraps the
// model's key to the escrow key that chip named (its private half sealed to
// that chip, ADR 0016) and sends the bundle, which is ciphertext, and the
// envelope. Nothing is released while the stop is on, nor to a chip whose
// measurement the stop list revokes; and a stop that comes meanwhile ends the
// move (cutMove). The target then proves the model comes back, by its own
// worker, under its own gate and record.

const consoleBundleLimit = 1 << 40 // 1 TiB

type moveFailure struct {
	status        int
	code, message string
	why           error // where another error says it
}

func (f *moveFailure) Error() string { return f.code + ": " + f.said(error.Error) }

// said is what happened, and why in those words: whole for this server's log, and
// without where its files are for the person (errors.ForPeer).
func (f *moveFailure) said(words func(error) string) string {
	if f.why == nil {
		return f.message
	}
	return f.message + ": " + words(f.why)
}

func moveRefused(code, message string) *moveFailure {
	return &moveFailure{status: http.StatusConflict, code: code, message: message}
}

// Why the stop list keeps a model from leaving a server, or from coming to
// one.
var (
	errStopped = errors.New("the emergency stop is on at this server, or cannot be read")
	errRevoked = errors.New("the stop list of this server revokes what the new server runs")
)

// chip is what a server's chip is known by; the zero one is no server's.
type chip struct {
	kind        tee.Provider
	measurement tee.Measurement
}

// mayGo asks the stop list as it stands whether a model may go from here to
// that chip; of the zero chip, whether any may come or go.
func (s *consoleServer) mayGo(to chip) error {
	list, err := s.stop.list()
	denied, _ := list.Denies(to.kind, to.measurement)
	switch {
	case err != nil, list.StopAll:
		return errStopped
	case denied:
		return errRevoked
	}
	return nil
}

// moveAway is the move under way from this server, as a stop ends it.
type moveAway struct {
	end context.CancelCauseFunc

	mu   sync.Mutex
	peer *consolePeer // the new server, once this one speaks to it
	to   chip         // its chip, once it has shown it
}

func (m *moveAway) speaksTo(peer *consolePeer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peer = peer
}

func (m *moveAway) goesTo(to chip) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.to = to
}

// cutMove ends what a list that has come into force stops: the move under way
// from here, and the files on their way here. Once it returns nothing more of
// a model leaves this server: its connections to the new one are closed, and
// what they had not sent yet is dropped, a model's key among it.
func (s *consoleServer) cutMove(list revocation.List) {
	if list.StopAll {
		s.arriveMu.Lock()
		for rc := range s.arriving {
			_ = rc.SetReadDeadline(time.Unix(1, 0)) // long past: nothing more is read
		}
		s.arriveMu.Unlock()
	}
	m := s.away.Load()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if denied, _ := list.Denies(m.to.kind, m.to.measurement); !denied {
		return
	}
	why := errStopped
	if !list.StopAll {
		why = errRevoked
	}
	m.end(why)
	if m.peer != nil {
		m.peer.cut()
	}
}

// cutOff is why a step of a move failed: the stop that ended the move, where
// one did, or err.
func cutOff(ctx context.Context, err error) error {
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errStopped):
		return moveRefused("stopped", "the emergency stop ended the move: the model's key has not left this server")
	case errors.Is(cause, errRevoked):
		return moveRefused("target_revoked", "a new stop list revokes what the new server runs, and ended the move: the model's key has not left this server")
	}
	return err
}

// handleMove carries out a signed order.
func (s *consoleServer) handleMove(w http.ResponseWriter, r *http.Request, p console.Person) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, consoleMaxBody))
	if err != nil {
		consoleError(w, http.StatusBadRequest, "decode_body", "the order is too long")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(s.clock.Now().Add(console.MoveMaxTime))
	_ = rc.SetReadDeadline(s.clock.Now().Add(console.MoveMaxTime))
	if !s.moveMu.TryLock() {
		consoleError(w, http.StatusConflict, "move_under_way", "this server is handing a model over now, and does so one at a time")
		return
	}
	defer s.moveMu.Unlock()

	by, _, err := s.stop.operator()
	if err != nil {
		s.refuse(w, stopKeyUnreadable(err))
		return
	}
	order, err := console.ParseMoveOrder(raw, by.Key, s.stop.cfg.KeyID, s.cert.Certificate[0], s.clock.Now())
	if err != nil {
		s.log.Warn("sagvd console: a move order was refused", "person", logSafe(p.Name), "err", err.Error())
		consoleError(w, http.StatusForbidden, "order_refused", "this order is not one the holder of the operator key signed for this server, now")
		return
	}
	if s.movesDone[order.OrderID] {
		consoleError(w, http.StatusConflict, "order_used", "this order was carried out already")
		return
	}
	if order.IssuedAt.Before(s.movesSince) {
		consoleError(w, http.StatusConflict, "order_too_early", "this order may have been carried out before this server was started: sign a new one in a few minutes")
		return
	}
	timed, cancel := context.WithTimeout(r.Context(), console.MoveMaxTime)
	defer cancel()
	ctx, end := context.WithCancelCause(timed)
	defer end(nil)
	// A stop finds the move from here on, and one before it the question
	// below does.
	away := &moveAway{end: end}
	s.away.Store(away)
	defer s.away.Store(nil)
	err = s.unlessStopped(console.ActionPayload{
		Schema: console.ActionSchema, Action: console.ActionMoveOrdered, Person: p.Name, ByKeyHex: p.PublicKeyHex, Role: p.Role,
		Subject: order.To.Label, OrderID: order.OrderID, Bundle: order.Bundle,
	}, chip{})
	switch {
	case errors.Is(err, errStopped):
		consoleError(w, http.StatusConflict, "stopped", "the emergency stop is on, or cannot be read: this server releases nothing")
		return
	case err != nil:
		s.fault(w, http.StatusServiceUnavailable, "audit_unavailable", "the record could not be written, so nothing was changed", err)
		return
	}
	s.movesDone[order.OrderID] = true
	resp, err := s.carryOut(ctx, away, order, p)
	if err != nil {
		var f *moveFailure
		if errors.As(err, &f) {
			s.log.Warn("sagvd console: the move did not happen", "order", logSafe(order.OrderID), "code", f.code, "detail", logSafe(f.said(error.Error)))
			consoleError(w, f.status, f.code, f.said(shared_errors.ForPeer))
			return
		}
		s.log.Error("sagvd console: the move failed", "order", logSafe(order.OrderID), "err", err.Error())
		consoleError(w, http.StatusBadGateway, "move_failed", "the move did not finish: "+shared_errors.ForPeer(err))
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// carryOut is the move itself, in the order it must happen. The model's key
// goes last: the bundle, which is ciphertext, may take hours, and a stop
// pressed meanwhile keeps the key here.
func (s *consoleServer) carryOut(ctx context.Context, away *moveAway, order console.MoveOrder, p console.Person) (console.MoveResponse, error) {
	start := s.clock.Now()
	var out console.MoveResponse
	bundles, read := s.bundles()
	if !read {
		return out, &moveFailure{status: http.StatusInternalServerError, code: "state_unreadable", message: "the sealed models here cannot be read"}
	}
	if !console.ValidBundleName(order.Bundle) || !slices.Contains(bundles, order.Bundle) {
		return out, moveRefused("no_genome", "this sealed model is not on this server")
	}
	if s.api == nil || s.api.genomes == nil {
		return out, moveRefused("no_genome", "this server has no sealed models")
	}
	peer, err := s.dialTarget(order.To)
	if err != nil {
		return out, &moveFailure{status: http.StatusBadRequest, code: "target_unreadable", message: err.Error()}
	}
	if bytes.Equal(peer.certDER, s.cert.Certificate[0]) {
		return out, moveRefused("target_is_source", "a server cannot move a model to itself")
	}
	away.speaksTo(peer)
	defer peer.client.CloseIdleConnections()
	// On the target's list for this move.
	if err := peer.call(ctx, http.MethodPost, "/v1/console/join", jsonBody(console.JoinRequest{Code: order.To.JoinCode}), nil); err != nil {
		return out, cutOff(ctx, &moveFailure{status: http.StatusBadGateway, code: "target_refused", message: "the new server did not let this one in", why: err})
	}

	// The target's chip, asked and verified here.
	kind, verdict, err := peer.check(ctx, order.To, s.cacheDir)
	if err != nil {
		return out, cutOff(ctx, notProved(err))
	}
	to := chip{kind: kind, measurement: verdict.Measurement}
	away.goesTo(to)
	switch err := s.mayGo(to); {
	case errors.Is(err, errRevoked):
		return out, moveRefused("target_revoked", "the stop list of this server revokes what the new server runs: no model goes there")
	case err != nil:
		return out, moveRefused("stopped", "the emergency stop is on, or cannot be read: this server releases nothing")
	}
	if stop := verdict.State.Stop; stop.StopAll || stop.Error != "" {
		return out, moveRefused("target_stopped", "the emergency stop is on at the new server, or cannot be read there")
	}
	if slices.Contains(verdict.State.Genomes, order.Bundle) && !slices.Contains(verdict.State.Keyless, order.Bundle) {
		return out, moveRefused("already_here", "this model is on the new server already")
	}
	if verdict.State.EscrowPublicKeyPEM == "" {
		return out, moveRefused("target_no_key", "the new server has no key to receive a model under")
	}
	targetKey, err := escrow.ParsePublicPEM([]byte(verdict.State.EscrowPublicKeyPEM))
	if err != nil {
		return out, &moveFailure{status: http.StatusConflict, code: "target_no_key", message: "the new server's key does not read", why: err}
	}
	out.Bundle = order.Bundle
	out.TargetMeasurement = hex.EncodeToString(verdict.Measurement)
	out.EscrowKey = escrow.KeyTag(targetKey)

	envelope, err := s.envelopeFor(order.Bundle, targetKey)
	if err != nil {
		return out, &moveFailure{status: http.StatusInternalServerError, code: "key_unavailable", message: "this server could not open the model's key", why: err}
	}

	path := filepath.Join(s.genomeDir, order.Bundle)
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return out, err
	}
	out.BundleSHA256 = hex.EncodeToString(sum.Sum(nil))
	info, err := f.Stat()
	if err != nil {
		return out, err
	}
	out.Bytes = info.Size()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return out, err
	}
	if err := peer.put(ctx, order.Bundle, f, out.Bytes, out.BundleSHA256); err != nil {
		return out, cutOff(ctx, notTaken("the model", err))
	}
	key := &leavingKey{envelope: bytes.NewReader(envelope), release: func() error { return s.releaseKey(p, order, out, to, verdict) }}
	envSum := sha256.Sum256(envelope)
	err = peer.put(ctx, order.Bundle+".escrow", key, int64(len(envelope)), hex.EncodeToString(envSum[:]))
	if left, refused := key.over(); !left {
		switch {
		case refused != nil:
			return out, refused
		case err == nil:
			err = errors.New("it answered before it was given it")
		}
		return out, cutOff(ctx, notTaken("the model's key", err))
	}
	if err != nil {
		return out, keyUnheard(ctx, err)
	}
	out.Seconds = s.clock.Now().Sub(start).Seconds()
	if err := s.record(console.ActionPayload{
		Schema: console.ActionSchema, Action: console.ActionModelSent, Person: p.Name, ByKeyHex: p.PublicKeyHex, Subject: order.To.Label,
		OrderID: order.OrderID, Bundle: order.Bundle, SHA256: out.BundleSHA256, Bytes: out.Bytes,
	}); err != nil {
		s.log.Error("sagvd console: a model was handed over, and that it arrived is not on the record", "order", logSafe(order.OrderID), "err", err.Error())
		out.NotRecorded = shared_errors.ForPeer(err)
	}
	s.log.Info("sagvd console: a model was handed over", "order", logSafe(order.OrderID), "bundle", logSafe(order.Bundle), "bytes", out.Bytes, "seconds", out.Seconds)
	return out, nil
}

// unlessStopped puts on the record what a move does here, where the stop list
// in force lets a model go to that chip, or any come and go (mayGo). No other
// list comes into force in between: on the record none of it stands after a
// stop that was in force before it.
func (s *consoleServer) unlessStopped(p console.ActionPayload, to chip) error {
	defer s.stop.hold()()
	if err := s.mayGo(to); err != nil {
		return err
	}
	return s.record(p)
}

// releaseKey puts on the record that a model's key leaves this server, before
// it does, and only where the stop list in force lets it.
func (s *consoleServer) releaseKey(p console.Person, order console.MoveOrder, out console.MoveResponse, to chip, verdict console.Verdict) error {
	switch err := s.unlessStopped(modelReleased(p, order, out, verdict), to); {
	case errors.Is(err, errStopped):
		return moveRefused("stopped", "the emergency stop is on, or cannot be read: the model's file is on the new server, and its key has not left this one")
	case errors.Is(err, errRevoked):
		return moveRefused("target_revoked", "the stop list of this server revokes what the new server runs: the model's file is there, and its key has not left this server")
	case err != nil:
		return &moveFailure{status: http.StatusServiceUnavailable, code: "audit_unavailable", message: "the record could not be written, so the model's key was not sent", why: err}
	}
	return nil
}

// leavingKey is a model's key, in its envelope, as it leaves this server. It
// is read once the new server has said that it takes it, which may be long
// after it was asked to: at that moment, and not before, it is released.
type leavingKey struct {
	release func() error

	mu       sync.Mutex
	envelope io.Reader
	asked    bool // release was, or never will be
	left     bool
	refused  error
}

// Read implements io.Reader.
func (k *leavingKey) Read(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.asked {
		k.asked = true
		k.refused = k.release()
		k.left = k.refused == nil
	}
	if !k.left {
		return 0, errors.New("the model's key stays here")
	}
	return k.envelope.Read(p)
}

// over says, once nothing more is to be read of the key, whether it left this
// server, and why it was not released where that was asked.
func (k *leavingKey) over() (left bool, refused error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked = true
	return k.left, k.refused
}

// keyUnheard is the end of a move whose key had left this server when it
// failed: unless the new server says that it did not keep it, it may have it.
func keyUnheard(ctx context.Context, err error) error {
	var refusal *peerRefusal
	if errors.As(err, &refusal) {
		return notTaken("the model's key", err)
	}
	f := &moveFailure{status: http.StatusBadGateway, code: "key_on_its_way"}
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errStopped):
		f.message = "the emergency stop ended the move while the model's key was on its way: it may have reached the new server, and the stop has to be pressed there too"
	case errors.Is(cause, errRevoked):
		f.message = "a new stop list revokes what the new server runs, and ended the move while the model's key was on its way: it may have reached that server"
	default:
		f.message, f.why = "the model's key was on its way when the move failed, and it may have reached the new server", err
	}
	return f
}

// notTaken is why a file did not get to the target.
func notTaken(what string, err error) error {
	var refusal *peerRefusal
	if errors.As(err, &refusal) && refusal.Code == "stopped" {
		return moveRefused("target_stopped", "the emergency stop is on at the new server, or cannot be read there: it did not take "+what)
	}
	return fmt.Errorf("sending %s: %w", what, err)
}

// modelReleased is the record of a model's key given to another server's
// chip: who ordered it, and what that chip showed this one.
func modelReleased(p console.Person, order console.MoveOrder, to console.MoveResponse, verdict console.Verdict) console.ActionPayload {
	return console.ActionPayload{
		Schema: console.ActionSchema, Action: console.ActionModelReleased, Person: p.Name, ByKeyHex: p.PublicKeyHex, Subject: order.To.Label,
		OrderID: order.OrderID, Bundle: order.Bundle, Measurement: to.TargetMeasurement, EscrowKey: to.EscrowKey, TargetDetail: verdict.Detail,
	}
}

// nothingAt says that nothing is at path. A link is something, though it leads
// nowhere: what it leads to may be on a disk that is not mounted yet. So is what
// cannot be looked at.
func nothingAt(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, fs.ErrNotExist)
}

// keyFileOf is the file a sealed model's key is in beside it, where one is
// (nothingAt): whoever opens one that does not open is told why.
func (s *consoleServer) keyFileOf(bundleName string) string {
	name := strings.TrimSuffix(bundleName, ".genome") + ".key"
	if nothingAt(filepath.Join(s.genomeDir, name)) {
		return ""
	}
	return name
}

// keyless says that a sealed model here has no key beside it, in a file or
// in an envelope: it came without one, and nothing here opens it.
func (s *consoleServer) keyless(bundleName string) bool {
	return nothingAt(filepath.Join(s.genomeDir, bundleName+".escrow")) && s.keyFileOf(bundleName) == ""
}

// envelopeFor opens the model's key here, by the key file or this server's
// own envelope, and wraps it to the target's escrow key. The opened key is
// wiped before this returns.
func (s *consoleServer) envelopeFor(bundleName string, target escrow.PublicKey) ([]byte, error) {
	ref := genomeRef{Bundle: bundleName, KeyFile: s.keyFileOf(bundleName)}
	root, err := os.OpenRoot(s.genomeDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	// Only the header: a model of any size moves, and nothing of it is opened here.
	f, err := root.Open(bundleName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	rd, err := bundle.NewReader(f)
	if err != nil {
		return nil, err
	}
	keyID := rd.Header.KeyID
	dek, _, err := s.api.genomes.openKey(root, ref, bundleName, keyID)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	env, err := escrow.Seal(dek, keyID, target)
	if err != nil {
		return nil, err
	}
	return env.Marshal()
}

func jsonBody(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

// consolePeer is this listener as a client of another: the target's
// certificate pinned, this listener's key its identity there.
type consolePeer struct {
	base    string
	certDER []byte
	client  *http.Client

	mu    sync.Mutex
	conns []net.Conn // every connection made to it
	ended bool       // no other is made
}

// dial makes a connection to the target, which cut can close. Whoever closes it
// drops with it what this server has written there and its system has not sent
// yet: a move that is over before its time, by a stop or because whoever
// ordered it has left, sends nothing more.
func (c *consolePeer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if err := conn.(*net.TCPConn).SetLinger(0); err != nil {
		_ = conn.Close()
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	c.conns = append(c.conns, conn)
	return conn, nil
}

// cut closes every connection to the target at once, and no other is made.
func (c *consolePeer) cut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
	for _, conn := range c.conns {
		_ = conn.Close()
	}
}

func (s *consoleServer) dialTarget(to console.MoveTarget) (*consolePeer, error) {
	address := to.Address
	if !console.AddressRE.MatchString(address) {
		return nil, errors.New("the order's address is not a host and a port")
	}
	pass := console.Pass{ServerCertPEM: to.ServerCertPEM}
	der, err := pass.CertDER()
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	c := &consolePeer{base: "https://" + address, certDER: der}
	c.client = &http.Client{Transport: &http.Transport{
		DialContext:         c.dial,
		TLSClientConfig:     &tls.Config{RootCAs: pool, ServerName: console.ServerName, Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS13},
		TLSHandshakeTimeout: 30 * time.Second,
		IdleConnTimeout:     idle.Asker,
		// A file goes once the target has said that it takes it (put).
		ExpectContinueTimeout: console.MoveMaxTime,
	}}
	return c, nil
}

// peerRefusal is what the target answered in place of doing what it was asked.
type peerRefusal struct {
	status int
	console.ErrorBody
}

func (e *peerRefusal) Error() string { return fmt.Sprintf("%d %s: %s", e.status, e.Code, e.Message) }

// refusalIn is the refusal an answer is, or nil.
func refusalIn(status int, raw []byte) error {
	if status < 300 {
		return nil
	}
	refusal := &peerRefusal{status: status}
	_ = json.Unmarshal(raw, &refusal.ErrorBody)
	return refusal
}

func (c *consolePeer) call(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if err := refusalIn(resp.StatusCode, raw); err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// notProved says why the target is not held to be the server the order names:
// it did not prove itself, or nobody answered here who says which chips are
// genuine, and then its answer was neither found good nor found bad.
func notProved(err error) error {
	if errors.Is(err, tee.ErrUnreachable) {
		return &moveFailure{status: http.StatusBadGateway, code: "target_unverified", message: "the new server's chip could not be verified just now", why: err}
	}
	return &moveFailure{status: http.StatusConflict, code: "target_unproven", message: "the new server did not prove itself to this one", why: err}
}

// check asks the target's chip a question made here and verifies the answer
// here, with the pin the order carries. It gives the chip's kind too.
func (c *consolePeer) check(ctx context.Context, to console.MoveTarget, cacheDir string) (tee.Provider, console.Verdict, error) {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", console.Verdict{}, err
	}
	kind, verifier, err := to.Pin.Verifier(cacheDir)
	if err != nil {
		return "", console.Verdict{}, err
	}
	challenge := make([]byte, console.NonceBytes)
	if _, err := rand.Read(challenge); err != nil {
		return "", console.Verdict{}, err
	}
	var resp console.CheckResponse
	if err := c.call(ctx, http.MethodPost, "/v1/console/check", jsonBody(console.CheckRequest{NonceHex: hex.EncodeToString(challenge)}), &resp); err != nil {
		return "", console.Verdict{}, err
	}
	verdict, err := console.VerifyCheck(verifier, challenge, c.certDER, resp)
	return kind, verdict, err
}

// put hands one file over, streamed, once the target takes it: what it
// refuses by the file's name, or has by its hash, is not sent.
func (c *consolePeer) put(ctx context.Context, name string, body io.Reader, size int64, sum string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/v1/console/incoming/"+name, body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set(consoleSHA256Header, sum)
	req.Header.Set("Expect", "100-continue")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return refusalIn(resp.StatusCode, raw)
}

const consoleSHA256Header = "X-Content-SHA256"

// incomingPrefix begins the name of a file while it is on its way here.
const incomingPrefix = ".incoming-"

// dropPartFiles removes what files that were on their way here have left,
// where the daemon was cut off before they had arrived.
func (s *consoleServer) dropPartFiles() {
	entries, _ := os.ReadDir(s.genomeDir) // where it does not read, bundles says so
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasPrefix(e.Name(), incomingPrefix) {
			err := os.Remove(filepath.Join(s.genomeDir, e.Name()))
			s.log.Warn("sagvd console: a file that had not arrived whole when the daemon ended is removed", "name", e.Name(), "err", err)
		}
	}
}

// arrives notes that a file is on its way here, or is no more, by what ends
// its way.
func (s *consoleServer) arrives(rc *http.ResponseController, on bool) {
	s.arriveMu.Lock()
	defer s.arriveMu.Unlock()
	if on {
		s.arriving[rc] = true
	} else {
		delete(s.arriving, rc)
	}
}

// fileSHA256 is a file's hash, in hex, and its size.
func fileSHA256(path string) (sum string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if size, err = io.Copy(h, f); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// ofTheDisk says of the end of a file on its way here that the disk did not
// take it — it is full, it may be —, and not that the sender broke off.
func ofTheDisk(err error) bool {
	var file *fs.PathError
	return errors.As(err, &file)
}

// bringsModels says whether p is one from whom a model is taken, and tells
// them where they are not: a server on the list, or an owner.
func bringsModels(w http.ResponseWriter, p console.Person) bool {
	ok := p.Role == console.RolePeer || p.Role == console.RoleOwner
	if !ok {
		consoleError(w, http.StatusForbidden, "role_refused", "this person's role does not allow it")
	}
	return ok
}

// answersFor answers whoever brings a file of a name that is here already, and
// says whether one is. A model that came here without its key is taken as what
// it is, where the sender has the very same; no other is written over, nor one
// that cannot be read.
func (s *consoleServer) answersFor(w http.ResponseWriter, name, bundleName, want string) bool {
	path := filepath.Join(s.genomeDir, name)
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	var (
		sum  string
		size int64
	)
	if err == nil && s.keyless(bundleName) { // then it is the model, and not its envelope
		sum, size, err = fileSHA256(path)
	}
	switch {
	case err != nil:
		s.fault(w, http.StatusInternalServerError, "state_unreadable", "whether this file is on this server already cannot be told", err)
	case sum == strings.ToLower(want):
		writeJSON(w, http.StatusOK, console.IncomingResponse{Name: name, SHA256: sum, Bytes: size})
	default:
		consoleError(w, http.StatusConflict, "already_here", "a file of this name is on this server already")
	}
	return true
}

// handleIncoming takes a sealed model's bundle or its envelope from a server
// on the list. Both are ciphertext; the bundle is checked against the hash the
// sender states, and a name already here is refused, so a model cannot be
// replaced under a name by whoever reaches this door. The very bundle that is
// here without a key, sent again, is taken as what it is: its move was stopped
// before the key left, and goes on. Neither is taken while the emergency stop
// is on here, asked before a file is sent and again once it has arrived; one
// that is pressed meanwhile ends the file's way (cutMove).
func (s *consoleServer) handleIncoming(w http.ResponseWriter, r *http.Request, p console.Person) {
	if !bringsModels(w, p) {
		return
	}
	name := r.PathValue("name")
	bundleName := strings.TrimSuffix(name, ".escrow")
	if !console.ValidBundleName(bundleName) {
		consoleError(w, http.StatusBadRequest, "name_invalid", "this is not a sealed model's file name")
		return
	}
	want := r.Header.Get(consoleSHA256Header)
	if want == "" {
		consoleError(w, http.StatusBadRequest, "hash_required", "the sender must state the file's hash")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(s.clock.Now().Add(console.MoveMaxTime))
	_ = rc.SetWriteDeadline(s.clock.Now().Add(console.MoveMaxTime))
	limit := int64(consoleBundleLimit)
	if name != bundleName {
		limit = maxEnvelopeBytes
	}
	s.arrives(rc, true)
	defer s.arrives(rc, false)
	if s.mayGo(chip{}) != nil {
		consoleError(w, http.StatusConflict, "stopped", "the emergency stop is on at this server, or cannot be read: it takes no model in")
		return
	}
	if s.genomeDir == "" {
		consoleError(w, http.StatusConflict, "no_genomes_here", "this server keeps no sealed models: its configuration names no genome.bundle_dir")
		return
	}
	if s.answersFor(w, name, bundleName, want) {
		return
	}
	path := filepath.Join(s.genomeDir, name)
	tmp, err := os.CreateTemp(s.genomeDir, incomingPrefix+"*")
	if err != nil {
		s.fault(w, http.StatusInternalServerError, "not_written", "the file could not be written", err)
		return
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, sum), http.MaxBytesReader(w, r.Body, limit))
	switch {
	case err == nil:
	case s.mayGo(chip{}) != nil:
		consoleError(w, http.StatusConflict, "stopped", "the emergency stop is on at this server, or cannot be read: the file on its way here was not kept")
		return
	case ofTheDisk(err):
		s.fault(w, http.StatusInternalServerError, "not_written", "the file could not be written", err)
		return
	default:
		consoleError(w, http.StatusBadRequest, "not_received", "the file did not arrive whole")
		return
	}
	got := hex.EncodeToString(sum.Sum(nil))
	if got != strings.ToLower(want) {
		consoleError(w, http.StatusBadRequest, "hash_mismatch", "the file is not what the sender said it was")
		return
	}
	s.keepMu.Lock()
	defer s.keepMu.Unlock()
	if now, ok := s.admits(w, p.PublicKeyHex, console.RolePeer); !ok || !bringsModels(w, now) {
		return // the file was on its way for hours, it may be, and they are off the list since
	}
	switch _, err := os.Lstat(path); {
	case err == nil:
		consoleError(w, http.StatusConflict, "already_here", "a file of this name came to this server meanwhile")
		return
	case !errors.Is(err, fs.ErrNotExist): // it would be written over
		s.fault(w, http.StatusInternalServerError, "not_written", "the file could not be written", err)
		return
	}
	err = s.unlessStopped(console.ActionPayload{
		Schema: console.ActionSchema, Action: console.ActionModelReceived, Person: p.Name, ByKeyHex: p.PublicKeyHex, Role: p.Role, Bundle: name, SHA256: got, Bytes: n,
	}, chip{})
	switch {
	case errors.Is(err, errStopped):
		consoleError(w, http.StatusConflict, "stopped", "the emergency stop is on at this server, or cannot be read: the file on its way here was not kept")
		return
	case err != nil:
		s.fault(w, http.StatusServiceUnavailable, "audit_unavailable", "the record could not be written, so nothing was kept", err)
		return
	}
	if err := durable.Keep(tmp, path); err != nil {
		var unsynced *durable.Unsynced
		if errors.As(err, &unsynced) { // its sender goes by what is kept, and brings it again under this name: it is not to be there
			err = errors.Join(fmt.Errorf("the disk did not say that it keeps the file: %w", unsynced.Why), os.Remove(path))
		}
		s.fault(w, http.StatusInternalServerError, "not_written", "the file could not be written", err)
		return
	}
	s.log.Info("sagvd console: a sealed model arrived", "name", logSafe(name), "bytes", strconv.FormatInt(n, 10), "from", logSafe(p.Name))
	writeJSON(w, http.StatusOK, console.IncomingResponse{Name: name, SHA256: got, Bytes: n})
}
