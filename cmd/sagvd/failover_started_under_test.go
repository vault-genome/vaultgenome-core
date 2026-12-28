// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// A host is held to the policy it was started under from that start on, and
// not from its first alarm: started under the next policy and stopped again
// with nothing done, it refuses the policy before it, put back in its place. A
// quiet host does nothing else under a policy for weeks (finding A6-8). A
// policy that it refused holds it to nothing.
func TestFailoverCmd_APolicyPutBackIsRefusedByTheStartUnderTheNext(t *testing.T) {
	for what, host := range map[string]func(t *testing.T) (*failoverFixture, string){
		"the one release authority": func(t *testing.T) (*failoverFixture, string) {
			f := newFailoverFixture(t)
			return f, f.policy(t, string(tee.ProviderSimulated), f.operator)
		},
		"a custodian": func(t *testing.T) (*failoverFixture, string) {
			f := newFailoverFixture(t)
			f.asCustodianHost(t)
			return f, f.custodyPolicyWith(t, "failover-before.json", f.mine(t, 2))
		},
		"a machine of the reserve": func(t *testing.T) (*failoverFixture, string) {
			fs, _ := hostsOf(t, 1)
			spare := fs[0].asReserve(t, "site-4")
			spare.Endpoint = "https://reserve.example:8443"
			return fs[0], fs[0].custodyPolicyWith(t, "failover-before.json", func(c *failover.Custody) {
				c.Reserve, c.LostSeconds = []failover.Custodian{spare}, replacementLostSeconds()
			})
		},
		"a custodian of the ring": func(t *testing.T) (*failoverFixture, string) {
			f := newFailoverFixture(t)
			f.asCustodianHost(t)
			path, _ := f.ringPolicy(t, "failover-before.json", f.mine(t, 2))
			return f, path
		},
	} {
		t.Run(what, func(t *testing.T) {
			f, before := host(t)
			p := f.readPolicy(t, before)
			first := p.Serial
			signed := func(name string, serial uint64, ends time.Time) string {
				p := p
				p.Schema, p.Signature, p.Serial = "", nil, serial
				p.IssuedAt, p.NotAfter = ends.Add(-24*time.Hour), ends
				s, err := failover.Sign(p, f.operator)
				require.NoError(t, err)
				raw, err := json.Marshal(s)
				require.NoError(t, err)
				return writeFile(t, f.dir, name, raw)
			}
			next := signed("failover-next.json", first+1, p.NotAfter)
			late := signed("failover-late.json", first+7, time.Now().UTC().Add(-time.Hour).Truncate(time.Second))

			// A host that is told to stop before it starts comes as far as its
			// watch, and ends there.
			told, stop := context.WithCancel(context.Background())
			stop()
			start := func(policy string) (int, error) {
				args := []string{"-config", f.cfgPath, "-policy", policy, "-poll", "20ms"}
				if !p.NamesFleet() {
					args = append(args, "-outbox", f.outbox)
				}
				return runFailoverCmd(told, args)
			}
			for _, policy := range []string{before, late, next, next} {
				code, err := start(policy)
				if policy == late {
					require.Equal(t, failoverExitFailed, code)
					require.ErrorContains(t, err, fmt.Sprintf("policy serial %d expired at", first+7))
					continue
				}
				require.NoError(t, err)
				require.Equal(t, failoverExitRestored, code)
			}
			code, err := start(before)
			require.Equal(t, failoverExitFailed, code)
			require.ErrorContains(t, err, fmt.Sprintf("policy serial %d is older than serial %d already applied in the audit log", first, first+1))

			xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
			require.NoError(t, err)
			defer func() { _ = xcc.Close() }()
			var under []uint64
			for _, e := range audittest.Events(t, xcc.AuditChain) {
				require.Equal(t, audit_event.KindPolicyInForce, e.Kind, "a quiet host did something else")
				var in struct {
					PolicySerial uint64 `json:"policy_serial"`
				}
				require.NoError(t, json.Unmarshal(e.Payload, &in))
				under = append(under, in.PolicySerial)
			}
			require.Equal(t, []uint64{first, first + 1}, under, "the first start under each policy that stands is on the log, and no other")
		})
	}
}
