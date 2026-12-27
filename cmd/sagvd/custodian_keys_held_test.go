// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// holdingMaterials are the materials of cfg with its cross-cloud keys
// held, as `sagvd failover` holds them from its start (holdCrossCloud),
// zeroed and closed when the test ends.
func holdingMaterials(t *testing.T, cfg Config, clock shared_time.Clock) *materials {
	t.Helper()
	mat, err := LoadMaterials(cfg, clock)
	require.NoError(t, err)
	t.Cleanup(func() { mat.Store.Zeroize(); _ = mat.Close() })
	require.NoError(t, mat.holdCrossCloud(cfg, clock))
	return mat
}

// A custodian's acts on its log — a keeper's records and its reading on
// after a failover put something there, a failover carried out — are taken
// with the cross-cloud keys its command holds from its start (ADR 0023:
// unsealed at start, zeroed on exit): with the audit key's file and the
// transport's client key gone once the host stood, each act still is, and
// what it records is on the log. As first built each act unsealed both
// again, and on a host that seals to its chip and its vTPM an act took
// seconds. Once the materials are closed the audit key signs nothing.
func TestCustodianHost_ItsActsOnTheLogUnsealNothing(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	cert, key := selfSignedPair(t, f.dir, "xcc-client")
	f.cfg.CrossCloud.TransportTLS = TLSClientConfig{Enabled: true, ClientCert: cert, ClientKey: key, CABundle: cert}
	pol := f.readPolicy(t, f.custodyPolicyWith(t, "failover-custody-held.json", f.mine(t, 2)))
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	t.Cleanup(func() { mat.Store.Zeroize(); _ = mat.Close() })
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	custodianKeys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	logger := slog.New(slog.DiscardHandler)
	host, err := newCustodianHost(f.cfg, clock, mat, pol, custodianKeys, logger)
	require.NoError(t, err)
	require.NoError(t, host.tendPrimary(f.outbox, nil, time.Second))
	tt := host.tendingNow()
	require.NotNil(t, tt)

	require.NoError(t, os.Remove(f.cfg.Keys.AuditSigning.SeedPath))
	require.NoError(t, os.Remove(key))

	err = host.keeperConfig().Journal(func(_ []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		return emit(audit_event.KindCrossCloudHandshakeInitiated, []byte(`{}`))
	})
	require.NoError(t, err, "a keeper's record, once the host stood, unseals nothing")
	run := &failoverRun{cfg: f.cfg, pol: pol, clock: clock, mat: mat, logger: logger, outbox: f.outbox, poll: 20 * time.Millisecond,
		custodianKeys: &custodianKeys, host: host, lastWord: lastWordDir(f.cfg)}
	_, err = run.carryOut(func(*failover.Executor) error { return nil })
	require.NoError(t, err, "a failover carried out, once the host stood, unseals nothing")
	require.NoError(t, tt.tend(t.Context()), "nor does a keeper reading on what the failover put on the log")

	events, err := host.readLog()
	require.NoError(t, err)
	kinds := make([]audit_event.Kind, len(events))
	for i, e := range events {
		kinds[i] = e.Kind
	}
	require.Contains(t, kinds, audit_event.KindCrossCloudHandshakeInitiated, "what the act recorded is on the log")

	held := mat.crossCloud
	_, err = held.auditStore.Sign(held.auditKID, keys.PurposeSigningAudit, []byte("x"))
	require.NoError(t, err, "while the command runs the audit key signs")
	mat.Store.Zeroize()
	require.NoError(t, mat.Close())
	_, err = held.auditStore.Sign(held.auditKID, keys.PurposeSigningAudit, []byte("x"))
	require.Error(t, err, "once the materials are closed it signs nothing")
}

// An opening of the cross-cloud materials on held keys unseals nothing: it
// opens with the key files gone, and records under the held audit key. Off
// cross-cloud it is nothing; with no keys held it is refused, not loaded
// at the act. An opening of one act (LoadCrossCloudMaterials) unseals its
// own and zeroes them when it is closed.
func TestOpenCrossCloudMaterials_UnsealsNothing(t *testing.T) {
	f := newFailoverFixture(t)
	clock := shared_time.NewSystemClock()
	held, err := loadCrossCloudKeys(f.cfg, clock)
	require.NoError(t, err)
	defer func() { _ = held.Close() }()
	require.NoError(t, os.Remove(f.cfg.Keys.AuditSigning.SeedPath))

	xcc, err := openCrossCloudMaterials(f.cfg, clock, held)
	require.NoError(t, err)
	_, err = xcc.AuditEmitter.Emit(audit_event.KindCrossCloudHandshakeInitiated, []byte(`{}`), "", "", "")
	require.NoError(t, err)
	require.Same(t, held.transport, xcc.Transport, "the transport is the one the keys hold")
	require.NotEmpty(t, audittest.Events(t, xcc.AuditChain))
	require.NoError(t, xcc.Close())
	_, err = held.auditStore.Sign(held.auditKID, keys.PurposeSigningAudit, []byte("x"))
	require.NoError(t, err, "an opening on held keys leaves them held when it closes")

	_, err = openCrossCloudMaterials(f.cfg, clock, nil)
	require.ErrorContains(t, err, "no cross-cloud keys are held")
	off := f.cfg
	off.CrossCloud.Enabled = false
	xcc, err = openCrossCloudMaterials(off, clock, nil)
	require.NoError(t, err)
	require.Nil(t, xcc)

	_, err = LoadCrossCloudMaterials(f.cfg, clock)
	require.ErrorContains(t, err, "keys.audit_signing", "an opening of one act unseals its keys")
}

// The materials hold the cross-cloud keys once: a second hold is refused;
// a key that does not open is known at the hold, where the command starts;
// off cross-cloud nothing is held.
func TestMaterials_HoldTheCrossCloudKeysOnce(t *testing.T) {
	f := newFailoverFixture(t)
	clock := shared_time.NewSystemClock()
	mat := holdingMaterials(t, f.cfg, clock)
	require.NotNil(t, mat.crossCloud)
	require.ErrorContains(t, mat.holdCrossCloud(f.cfg, clock), "held already")

	off := f.cfg
	off.CrossCloud.Enabled = false
	none, err := LoadMaterials(off, clock)
	require.NoError(t, err)
	defer func() { none.Store.Zeroize(); _ = none.Close() }()
	require.NoError(t, none.holdCrossCloud(off, clock))
	require.Nil(t, none.crossCloud)

	noTransport := f.cfg
	noTransport.CrossCloud.TransportTLS = TLSClientConfig{Enabled: true, ClientCert: filepath.Join(f.dir, "absent.crt"), ClientKey: filepath.Join(f.dir, "absent.key"), CABundle: filepath.Join(f.dir, "absent-ca.crt")}
	other, err := LoadMaterials(noTransport, clock)
	require.NoError(t, err)
	defer func() { other.Store.Zeroize(); _ = other.Close() }()
	require.ErrorContains(t, other.holdCrossCloud(noTransport, clock), "load mTLS client cert/key")
	require.Nil(t, other.crossCloud)
}

// unsealedAtTheStart are the functions of this package, by name, where a
// signing key or the cross-cloud keys may be unsealed: where a command
// starts, and what unseals them for it — holdCrossCloud, and
// LoadCrossCloudMaterials for a command of one act; LoadMaterials, the
// return path's audit log that sagvd serve opens as it starts, the
// identity it prints.
var unsealedAtTheStart = map[string][]string{
	// What unseals them.
	"loadSigningKey":     {"LoadMaterials", "loadCrossCloudKeys", "openReturnPathAudit", "runIdentityCmd"},
	"loadCrossCloudKeys": {"holdCrossCloud", "LoadCrossCloudMaterials"},
	"buildHTTPTransport": {"loadCrossCloudKeys"},
	// Where a command starts.
	"holdCrossCloud":          {"runFailoverCmd"},
	"LoadCrossCloudMaterials": {"runCrossCloudConfirmCmd", "runCrossCloudRestoreCmd"},
}

// A signing key and the cross-cloud keys are unsealed where a command
// starts and nowhere else (ADR 0023): in this package's code, every call
// of what unseals them is in a function unsealedAtTheStart names for it.
// A call anywhere else — an act that loads them anew — is named by its
// file and line.
func TestCrossCloud_KeysAreUnsealedWhereACommandStarts(t *testing.T) {
	faults := unsealedFaults(t, ".")
	require.Empty(t, faults)

	// The check finds such a call: one put in an act.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "act.go"), []byte(`package main

func (r *failoverRun) onTheLog() { _, _ = LoadCrossCloudMaterials(r.cfg, r.clock) }
`), 0o600))
	require.Equal(t, []string{"act.go:3: LoadCrossCloudMaterials in onTheLog"}, unsealedFaults(t, dir))
}

// unsealedFaults are the calls of dir's Go files, tests aside, of what
// unsealedAtTheStart names, made outside the functions it names for them.
func unsealedFaults(t *testing.T, dir string) []string {
	t.Helper()
	fset := token.NewFileSet()
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)
	var faults []string
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var callee string
				switch f := call.Fun.(type) {
				case *ast.Ident:
					callee = f.Name
				case *ast.SelectorExpr:
					callee = f.Sel.Name
				}
				allowed, watched := unsealedAtTheStart[callee]
				if watched && !slices.Contains(allowed, fn.Name.Name) {
					pos := fset.Position(call.Pos())
					faults = append(faults, filepath.Base(pos.Filename)+":"+strconv.Itoa(pos.Line)+": "+callee+" in "+fn.Name.Name)
				}
				return true
			})
		}
	}
	return faults
}
