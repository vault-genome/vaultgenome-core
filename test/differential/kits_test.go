//go:build differential

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package differential holds the judges of the hardware kits to the records
// of real runs.
package differential

// A kit that proves something on real machines says itself whether its run
// did: its check.sh reads the record and says PASS, or FAIL and why. Here
// the judges are judged. The newest good run of a kit is a PASS. A copy of
// it with one fault is a FAIL, in a line that names the thing at fault. A
// record of empty files, or of none, shows nothing. A judge that is not in
// the table fails the test, and so does a thing asked that no fault here
// spoils: it could not fail.
//
//	VG_RECORDS=/path/to/evidence go test -tags differential ./test/differential/ -count=1

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const kits = "../../scripts/hardware-test"

// A fault spoils one thing in a copy of a record: in this file (a pattern:
// the first that matches it) whatever matches the expression old becomes
// new. The judge has to say so in a line with these words.
type fault struct{ words, file, old, new string }

// judged is a kit, its newest good run, and the faults its judge has to find.
type judged struct {
	kit, run string
	faults   []fault
	some     bool // of a judge that asks hundreds of things, these are a few
}

var table = []judged{
	{kit: "air-gap", run: "20261023T220138Z", faults: airGap},
	{kit: "air-gap", run: "20261015T223003Z", faults: slices.Concat(airGap, []fault{ // with a release
		{"the 12 signed files of the release", "release-offline.txt", `sagvd: Verified OK`, `sagvd: FAILED`},
	})},
	{kit: "authority-loss", run: "20261023T223742Z", faults: []fault{
		{"the lost machine and the new one took their measurement", "b/sagvd-identity.json", `"tee_provider": "gcp-`, `"tee_provider": "not-`},
		{"all 7 key files were sealed", "b/seal-keys-worker.json", `"tee": "gcp-`, `"tee": "not-`},
		{"with the keys of the lost one", "b/sagvd-identity.json", `"audit_public_key_pem": "`, `"audit_public_key_pem": "another `},
		{"the escrow key of the lost one", "b/escrow-reprovision.json", `"source": "stdin"`, `"source": "generated"`},
		{"holds every job it had finished", "b/audit-verify-replica.json", `"ok":true`, `"ok":false`},
		{"lost in the middle of a job", "b/audit-events.jsonl", `"kind":"REQUEST_RECEIVED"`, `"kind":"SESSION_ISSUED"`},
		{"took that job up by itself", "b/sagvd.log", `sagvd job resumed after a restart`, `sagvd dispatching job`},
		{"a new job went through it too", "b/job-second-after-loss.json", `"level":"EXACT"`, `"level":"EQUIVALENT"`},
		{"goes on from the one machine to the other", "b/audit-verify.json", `"ok":true`, `"ok":false`},
	}},
	{kit: "azure-sev-snp/returnpath-e2e", run: "20261024T174525Z", faults: slices.Concat(returnPathHost, thieves, []fault{
		{"had proven this machine's chip and its boot", "audit-events.jsonl", `"pcr_digest_hex":"`, `"pcr_digest_hex":"0`},
		{"whose policy names another boot", "sagvd-otherboot.log", `sagvd return-path handshake failed`, `sagvd session opened`},
		{"sealed on the machine was gated", "job.json", `"level":"EXACT"`, `"level":"EQUIVALENT"`},
		{"the audit log verifies, and holds the release", "audit-verify.json", `"ok":true`, `"ok":false`},
		{"it holds the refusal too", "audit-events.jsonl", `"outcome":"deny"`, `"outcome":"allow"`},
	})},
	{kit: "failover-cgpu", run: "20261023T233916Z", faults: slices.Concat(brokenInto, failedOver("authority", "primary/sentinel.json"), inOrder, gpuProven)},
	{kit: "failover-negatives", run: "20261023T221534Z", faults: slices.Concat(brokenInto, []fault{
		{"1. under a policy past its date", "standby/steps.txt", `(run 1 \(policy serial \d+\): sagvd failover exit=)3`, `${1}0`},
		{"2. with the newest genome older", "standby/report-2.json", `the policy allows at most 1s`, `it was not sealed`},
		{"3. with every genome younger", "standby/report-3.json", `"status": "declined"`, `"status": "restored"`},
		{"4. with the operator's stop in force", "standby/report-4.json", `operator stop in force`, `no such file`},
		{"5. for a standby that the policy does not name", "standby/report-5.json", `releases only to its standby`, `has expired`},
		{"6. with one byte of the newest genome changed", "standby/tamper.txt", `before: `, `before: 0`},
		{"7. a second time", "standby/failover-7.log", `already carried out a failover`, `has expired`},
		{"8. under a policy that another key has signed", "standby/failover-8.log", `signature does not verify`, `policy has expired`},
		{"has every answer", "standby/audit-events.jsonl", `"decision":"declined"`, `"decision":"failover"`},
	})},
	{kit: "failover-region-loss", run: "20261024T000020Z", faults: slices.Concat([]fault{
		{"the primary lost its power", "primary/steps.txt", `still training`, `finished`},
		{"its last word was that all is well", "authority/last-heartbeat.json", `"status": "watching"`, `"status": "compromised"`},
		{"nothing but silence", "authority/failover-policy.json", `"compromise_report": false`, `"compromise_report": true`},
		{"deleted with its disk", "operator/operator-destroy.txt", `left: none`, `left: one`},
	}, failedOver("authority", "authority/last-heartbeat.json"), inOrder, gpuProven)},
	{kit: "failover-tdx", run: "20261023T223033Z", faults: slices.Concat(brokenInto, failedOver("authority", "primary/sentinel.json"), inOrder, []fault{
		{"Intel's signed documents", "authority/cache-pcs-tdx-tcb-*.json", `(?s).+`, ``},
	})},
	{kit: "failover-tdx-authority", run: "20261023T225502Z", faults: slices.Concat(brokenInto, ceremony("authority"), failedOver("authority", "primary/sentinel.json"), inOrder)},
	{kit: "gcp-drill", run: "20261023T233401Z", faults: []fault{
		{"both machines did every step", "gpu/DONE", `DONE`, `FAILED`},
		{"sealed inside a confidential machine", "source/system.txt", ` SEV-SNP`, ``},
		{"less than a hundredth", "source/seal.json", `"bundle_bytes":\d+`, `"bundle_bytes":988097824`},
		{"on the machine that made it", "source/gate-source-cpu.json", `"exact":true`, `"exact":false`},
		{"trained again there from its recipe", "source/replay-source-cpu.json", `"exact": true`, `"exact": false`},
		{"what came out of the bundle", "gpu/verify-gpu.json", `"authenticated":true`, `"authenticated":false`},
		{"on its GPU the model passed the gate", "gpu/gate-gpu.json", `"n_mismatch":0`, `"n_mismatch":1`},
		{"on its processor too", "gpu/measure-intel-cpu.json", `"greedy_same": 16`, `"greedy_same": 15`},
		{"of another maker", "gpu/measure-intel-cpu.json", `"processor": "Intel`, `"processor": "AMD`},
		{"how far a training on the GPU ends", "gpu/replay-gpu.json", `"device": "cuda"`, `"device": "cpu"`},
	}},
	{kit: "gcp-failover", run: "20261128T181026Z", faults: slices.Concat(brokenInto, ceremony("standby"), failedOver("standby", "primary/sentinel.json"), []fault{
		{"a thief with the primary's stolen key", "standby/rogue-outbox.txt", `gen-000002\.seal\.json`, `gen-000001.seal.json`},
		{"refused it by the measurement of that chip", "standby/rogue-report.json", `attestation does not verify`, `no such file`},
		{"carried to that chip, did not open", "standby/stolen-sealed-identity.err", `this host does not open it`, `no such file`},
		{"it has the steps in their order", "standby/steps.txt", `audit log verify .*`, `${0}, and every event`}, // and the record has none
	})},
	{kit: "gcp-sev-snp/provision-e2e", run: "20261023T215532Z", faults: slices.Concat(returnPathHost, []fault{
		{"one command, told nothing of the chip", "provision.json", `"provider": "auto"`, `"provider": "gcp-sev-snp"`},
		{"it took AMD's certificates", "provision.out", `, a root this build pins`, ``},
		{"are the ones the command wrote", "acp-compute.json", `\n$`, ``},
		{"the one the command pinned on the other side", "sagvd.log", `"peer_measurement":"`, `"peer_measurement":"0`},
		{"gated over the Return Path", "job.json", `"level":"EXACT"`, `"level":"EQUIVALENT"`},
		{"the audit log verifies, and holds the release", "audit-verify.json", `"ok":true`, `"ok":false`},
		{"the key it verifies under", "provision.json", `"audit_public_key_pem": "`, `"audit_public_key_pem": "another `},
	})},
	{kit: "gcp-sev-snp/returnpath-parallel", run: "20261024T002521Z", faults: parallel},
	{kit: "gcp-sev-snp/returnpath-rats", run: "20261023T220010Z", faults: slices.Concat(returnPathHost, thieves, []fault{
		{"was given this launch as its reference value", "runner/metadata.txt", `launch_measurement=`, `launch_measurement=0`},
		{"reached it by name over mutual TLS", "steps.txt", `well-known from the guest exit=0`, `well-known from the guest exit=60`},
		{"with the verifiers built in", "job-builtin.json", `"level":"EXACT"`, `"level":"EQUIVALENT"`},
		{"with the Verifier asked on both sides", "acp-compute.log", `"peer_verifier":"rats `, `"peer_verifier":"not `},
		{"keeps the Verifier's signed answer", "audit-events.jsonl", `"status":"affirming"`, `"status":"warning"`},
		{"an answer under another policy", "sagvd-policy.log", `appraised under policy`, `no answer`},
		{"with no Verifier to ask", "sagvd-down.log", `sagvd return-path handshake failed`, `sagvd session opened`},
		{"holds the two releases", "audit-verify.json", `"ok":true`, `"ok":false`},
		{"it holds every refusal", "audit-events.jsonl", `"outcome":"deny"`, `"outcome":"allow"`},
	})},
	{kit: "gcp-sev-snp/returnpath-soak", run: "20261024T060520Z", faults: slices.Concat(soak, restart)},
	{kit: "gcp-sev-snp/returnpath-soak", run: "20261024T025107Z", faults: slices.Concat(soak, restart, []fault{ // with a log in segments, and jobs that expire
		{"closed into segments as it grew", "audit-kinds.txt", `AUDIT_SEGMENT_CLOSED=\d+`, `AUDIT_SEGMENT_CLOSED=0`},
		{"with the oldest segment carried away", "audit-verify-shipped.json", `"ok":false`, `"ok":true`},
		{"told where that segment ended", "audit-verify-from-tip.json", `"ok":true`, `"ok":false`},
		{"one byte added to a segment", "audit-verify-tampered.json", `is not the file the chain recorded`, `is not there`},
		{"finished jobs left the job store", "snapshots.csv", `,[^,\n]+\n$`, ",0.0\n"},
	})},
	{kit: "gcp-tdx/returnpath-e2e", run: "20261023T215236Z", faults: slices.Concat(returnPathHost, thieves, []fault{
		{"sealed on the machine was gated", "job.json", `"level":"EXACT"`, `"level":"EQUIVALENT"`},
		{"the audit log verifies, and holds the release", "audit-verify.json", `"ok":true`, `"ok":false`},
		{"it holds the refusal too", "audit-events.jsonl", `"outcome":"deny"`, `"outcome":"allow"`},
		{"Intel's signed documents", "pcs-tdx-qe-identity.json", `(?s).+`, ``},
	})},
	{kit: "gcp-tdx/returnpath-parallel", run: "20261024T003147Z", faults: parallel},
	{kit: "gcp-tdx/returnpath-soak", run: "20261024T035713Z", faults: soak},
	{kit: "gpu-7b", run: "20261023T223653Z", faults: []fault{
		{"every step ran to its end", "steps.txt", `elapsed_seconds=`, `stopped after `},
		{"less than a hundredth", "seal.json", `"bundle_bytes":\d+`, `"bundle_bytes":1523127188`},
		{"what came out of the bundle", "verify.json", `"authenticated":true`, `"authenticated":false`},
		{"on the GPU that made it", "measure-gpu.json", `"exact": 16`, `"exact": 15`},
		{"trained again there from its recipe", "replay-gpu.json", `"losses_equal": true`, `"losses_equal": false`},
		{"both float doors refused", "gate-cpu.json", `"name":"native float","level":"FAIL"`, `"name":"native float","level":"EQUIVALENT"`},
		{"there too the model said the same", "measure-cpu.json", `"top1_same": 16`, `"top1_same": 15`},
	}},
	{kit: "gpu-exact", run: "20261023T222535Z", faults: []fault{
		{"a processor and an NVIDIA GPU ran one model", "nvidia-smi.txt", `NVIDIA L4`, `NVIDIA T4`},
		{"in float32 the two part", "probe.json", `(?s)(_f32".*?"first_divergent_layer": \[\s+)1`, `${1}-1`},
		{"in float32 the likeliest token", "probe.json", `(?s)(_f32".*?"top1_same": )"16/16"`, `${1}"15/16"`},
		{"in float64 the two part", "probe.json", `(?s)(_f64".*?"first_divergent_layer": \[\s+)1`, `${1}-1`},
		{"in float64 the likeliest token", "probe.json", `(?s)(_f64".*?"topk_order_same": )"16/16"`, `${1}"15/16"`},
		{"in integers the last projection", "probe.json", `"int_dot_cuda_hash": "`, `"int_dot_cuda_hash": "0`},
	}},
	{kit: "integer-door", run: "20261023T231242Z", faults: []fault{
		{"every step ran to its end", "steps.txt", `elapsed_seconds=`, `stopped after `},
		{"both divide whole numbers exactly", "divides-exactly.txt", `cuda divides exactly: True`, `cuda divides exactly: False`},
		{"what came out of the first bundle", "a-verify.json", `"authenticated":true`, `"authenticated":false`},
		{"what came out of the second", "b-open.json", `"ok":true`, `"ok":false`},
		{"made on the processor, gave the same bytes on the GPU", "a-measure-integer-cuda.json", `"exact": 16`, `"exact": 15`},
		{"made on the GPU, gave the same bytes on the processor", "b-measure-integer-cpu.json", `"exact": 3`, `"exact": 2`},
		{"each model still says what it says in floating point", "b-measure-integer-cpu.json", `"top1_same": 3`, `"top1_same": 2`},
		{"with no tolerance the GPU's float doors refused", "a-gate-cuda-tol0.json", `"name":"native float","level":"FAIL"`, `"name":"native float","level":"EQUIVALENT"`},
		{"with the usual tolerance", "a-gate-cuda.json", `"within_tolerance":true`, `"within_tolerance":false`},
		{"on the processor that made the model", "a-gate-cpu.json", `"exact":true`, `"exact":false`},
	}},
	{kit: "veraison-live", run: "20261023T215739Z", faults: []fault{
		{"ran against Veraison and passed", "go-test.log", `--- PASS`, `--- SKIP`},
		{"affirms the report of a real AMD SEV-SNP guest", "ear.jwt", `\.[^.]+\.`, `.e30.`}, // {}: an answer that says nothing
		{"the answer is of this session", "summary.json", `"session_nonce_hex": "`, `"session_nonce_hex": "00`},
		{"read the guest's measurement from the report by itself", "summary.json", `"local_measurement_equals_pin": true`, `"local_measurement_equals_pin": false`},
		{"every file of the record is as its sums say", "metadata.txt", `$`, "one more line\n"},
	}},

	{kit: "authority-quorum", run: "replace/20261129T023549Z", some: true, faults: []fault{
		{"custodian 3 did not finish", "legs.txt", `custodian-3=DONE`, `custodian-3=FAILED`},
		{"the audit log of custodian 3 does not verify", "custodian-3/audit-verify.json", `"ok":true`, `"ok":false`},
	}},
	{kit: "closed-turn", run: "20261118T014101Z", some: true, faults: []fault{
		{"the primary's replay of generation 1 is not exact", "primary/replay-1.json", `"exact": true`, `"exact": false`},
		{"the restored genome's files are not the primary's", "standby/restored.sha256", `(?m)^[0-9a-f]`, `x`},
		{"do not carry the chain's continuation", "authority/audit-kinds.txt", `CHAIN_CONTINUED`, `FAILOVER_DECIDED`},
	}},
	{kit: "fleet-ring", run: "three-clouds/lift/20261228T162617Z", some: true, faults: []fault{
		{"the operator's policy stands", "operator/policy-verify.txt", `stands`, `does not hold`},
		{"every file of the record is as its sums say", "steps.txt", `$`, "one more line\n"},
		{"had nothing uncommitted", "code-dirty.txt", `$`, "M one-file\n"},
	}},
}

// What several kits ask alike.

var airGap = []fault{
	{"denied this machine every way out", "firewall-rule.json", `"disabled": false`, `"disabled": true`},
	{"nor the bucket could be reached", "egress.txt", `bucket http=000`, `bucket http=403`},
	{"each daemon's cache was filled", "steps.txt", `prefetch worker exit=0`, `prefetch worker exit=1`},
	{"took their measurement from the chip", "acp-compute-identity.json", `"tee_provider": "gcp-`, `"tee_provider": "not-`},
	{"all 7 key files were sealed", "seal-keys-worker.json", `"tee": "gcp-`, `"tee": "not-`},
	{"verified each other from their caches", "job-airgap.json", `"level":"EXACT"`, `"level":"EQUIVALENT"`},
	{"the caches were then wiped", "cache-status-wiped.txt", `the caches are empty`, `one certificate`},
	{"without them the handshake was refused", "sagvd-wiped.log", `kdsintf\.amd\.com`, `example.org`},
	{"the refusal between the two jobs", "audit-events.jsonl", `"outcome":"deny"`, `"outcome":"allow"`},
	{"with the caches back from their copy", "job-restored.json", `"status":"succeeded"`, `"status":"failed"`},
	{"holds the two releases", "audit-verify.json", `"ok":true`, `"ok":false`},
}

var returnPathHost = []fault{
	{"took their measurement from the chip", "acp-compute-identity.json", `"tee_provider": "`, `"tee_provider": "not-`},
	{"key files are sealed to this machine", "sealed-files.txt", `'sealed_bytes': \d+`, `'sealed_bytes': 0`},
}

var thieves = []fault{
	{"the sealed key files opened nothing", "rogue-sealed-worker.log", `this host is simulated`, `no such file`},
	{"no such chip was refused at the handshake", "sagvd.log", `sagvd return-path handshake failed`, `sagvd session opened`},
}

var parallel = slices.Concat(returnPathHost, []fault{
	{"more than one worker asked", "steps.txt", `(?m)^workers=\d+$`, `workers=1`},
	{"with room for 1 at once", "steps.txt", `(round_max1: .*peak_sessions_active=)1`, `${1}2`},
	{"with room for 3 at once", "steps.txt", `(round_max3: .*peak_sessions_active=)3`, `${1}2`},
	{"all 6 jobs of that round succeeded", "job-max1-*.json", `"level":"EXACT"`, `"level":"EQUIVALENT"`},
	{"all 6 jobs of that round succeeded", "job-max3-*.json", `"status":"succeeded"`, `"status":"failed"`},
	{"both rounds are on one audit log", "audit-verify.json", `"ok":true`, `"ok":false`},
})

var soak = slices.Concat(returnPathHost, []fault{
	{"the record says what the soak was set to", "steps.txt", `soak_minutes=\d+`, `soak_minutes=`},
	{"every job of the soak succeeded", "jobs.csv", `,EXACT,([^\n]+\n)$`, `,EQUIVALENT,${1}`},
	{"with no gap", "snapshots.csv", `\n\d+(,[^\n]+\n)$`, "\n999999${1}"},
	{"it refused no worker", "snapshots.csv", `\n((?:[^,\n]+,){9})0\.0(,[^\n]+\n)$`, "\n${1}1.0${2}"},
	{"did not grow with the work", "snapshots.csv", `\n((?:[^,\n]+,){14})(\d+)(,[^\n]+\n)$`, "\n${1}${2}0${3}"},
	{"the audit log of the whole soak", "audit-verify.json", `"ok":true`, `"ok":false`},
})

var restart = []fault{
	{"started again over that log", "restart-audit-open.json", `"tip":"`, `"tip":"0`},
	{"and its job store", "restart-queue-open.json", `"finished":`, `"finished":1`},
}

var brokenInto = []fault{
	{"found a file touched, stopped, and left a report", "primary/sentinel.json", `"outcome": "compromised"`, `"outcome": "stopped"`},
}

// failedOver: the folder of the authority, and the file with the primary's own last word.
func failedOver(authority, word string) []fault {
	return []fault{
		{"was sealed to that machine's chip", "primary/steps.txt", `sealed=True`, `sealed=False`},
		{"failed over for the reason of this drill", authority + "/report.json", `"status": "restored"`, `"status": "declined"`},
		{"released the key to the standby that the policy names", authority + "/failover-verify.txt", ` standby: `, ` another: `},
		{"the primary itself said it had sealed last", word, `"generation": 1`, `"generation": 2`},
		{"passed the gate that the policy asks for", authority + "/report.json", `"fixtures": 16`, `"fixtures": 8`},
		{"sealed to the authority's own chip", authority + "/authority-identity.json", `"sealed:`, `"file:`},
		{"up to the event the drill ended with", authority + "/audit-verify.json", `"ok":true`, `"ok":false`},
	}
}

var inOrder = []fault{
	{"it has the steps in their order", "authority/audit-events.jsonl", `"kind":"KEY_RELEASE_AUTHORIZED"`, `"kind":"KEY_RELEASE_DENIED"`},
}

var gpuProven = []fault{
	{"held its boot and its GPU too", "authority/audit-events.jsonl", `"measurements_match":true`, `"measurements_match":false`},
}

func ceremony(authority string) []fault {
	return []fault{{"the recovery ceremony gave the authority its escrow key again", authority + "/escrow-reprovision.json", `"source": "stdin"`, `"source": "generated"`}}
}

// verdict is what a judge said of a record.
type verdict struct {
	shown, failed []string // the things it asked, by what it found
	code          int
	said          string
}

// line is what a judge says of one thing it asks; some print the time first.
var line = regexp.MustCompile(`(?m)^(?:[0-9:]{8} +)?(ok|FAIL) +(.+)$`)

// judge holds a record to its kit's check.sh.
func judge(t *testing.T, kit, record string) verdict {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(kits, kit, "check.sh"), record)
	out, err := cmd.CombinedOutput()
	require.NotNil(t, cmd.ProcessState, "%v", err)
	v := verdict{code: cmd.ProcessState.ExitCode(), said: string(out)}
	for _, l := range line.FindAllStringSubmatch(v.said, -1) {
		if l[1] == "ok" {
			v.shown = append(v.shown, l[2])
		} else {
			v.failed = append(v.failed, l[2])
		}
	}
	return v
}

// with is a copy of the record that has the fault.
func with(t *testing.T, f fault, record string) string {
	t.Helper()
	spoiled := t.TempDir()
	require.NoError(t, os.CopyFS(spoiled, os.DirFS(record)))
	files, err := filepath.Glob(filepath.Join(spoiled, f.file))
	require.NoError(t, err)
	require.NotEmpty(t, files, "the record has no %s", f.file)
	was, err := os.ReadFile(files[0])
	require.NoError(t, err)
	now := regexp.MustCompile(f.old).ReplaceAllString(string(was), f.new)
	require.NotEqual(t, string(was), now, "nothing in %s is %s", f.file, f.old)
	require.NoError(t, os.WriteFile(files[0], []byte(now), 0o600))
	return spoiled
}

// hollow is the record with every file of it empty.
func hollow(t *testing.T, record string) string {
	t.Helper()
	empty := t.TempDir()
	require.NoError(t, fs.WalkDir(os.DirFS(record), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		if d.IsDir() {
			return os.Mkdir(filepath.Join(empty, name), 0o700)
		}
		return os.WriteFile(filepath.Join(empty, name), nil, 0o600)
	}))
	return empty
}

func TestDifferential_KitJudges(t *testing.T) {
	records := os.Getenv("VG_RECORDS")
	require.NotEmpty(t, records, "VG_RECORDS names a checkout of https://github.com/vault-genome/evidence")
	for _, k := range table {
		t.Run(k.kit+"/"+k.run, func(t *testing.T) {
			t.Parallel()
			record := filepath.Join(records, "runs", k.kit, k.run)
			good := judge(t, k.kit, record)
			require.Zero(t, good.code, "a good run is no PASS:\n%s", good.said)
			require.NotEmpty(t, good.shown)
			require.Empty(t, good.failed)

			for _, f := range k.faults {
				v := judge(t, k.kit, with(t, f, record))
				if v.code != 1 || !slices.ContainsFunc(v.failed, func(l string) bool { return strings.Contains(l, f.words) }) {
					t.Errorf("%s with %q in place of %q: exit %d, and no FAIL that says %q:\n%s", f.file, f.new, f.old, v.code, f.words, v.said)
				}
			}
			if k.some {
				return
			}
			for _, l := range good.shown {
				if !slices.ContainsFunc(k.faults, func(f fault) bool { return strings.Contains(l, f.words) }) {
					t.Errorf("no fault in the table spoils this: %s", l)
				}
			}
			for what, nothing := range map[string]string{"empty files": hollow(t, record), "no file": t.TempDir()} {
				if v := judge(t, k.kit, nothing); v.code != 1 || len(v.shown) > 0 {
					t.Errorf("a record of %s: exit %d\n%s", what, v.code, v.said)
				}
			}
			if v := judge(t, k.kit, filepath.Join(t.TempDir(), "none")); v.code != 2 {
				t.Errorf("no record: exit %d\n%s", v.code, v.said)
			}
		})
	}
}

func TestDifferential_EveryKitJudgeIsInTheTable(t *testing.T) {
	t.Parallel()
	judges, err := filepath.Glob(filepath.Join(kits, "*", "check.sh"))
	require.NoError(t, err)
	deeper, err := filepath.Glob(filepath.Join(kits, "*", "*", "check.sh"))
	require.NoError(t, err)
	judges = append(judges, deeper...)
	require.NotEmpty(t, judges)
	for _, path := range judges {
		kit, err := filepath.Rel(kits, filepath.Dir(path))
		require.NoError(t, err)
		if !slices.ContainsFunc(table, func(k judged) bool { return k.kit == filepath.ToSlash(kit) }) {
			t.Errorf("%s has a check.sh, and no run in the table is held to it", kit)
		}
	}
}
