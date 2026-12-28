// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// noService is an address where nobody answers.
const noService = "http://127.0.0.1:1/"

// rimResponse is the answer of NVIDIA's service that was captured for id.
func rimResponse(t *testing.T, id string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/nvidia/rim-" + id + ".json")
	require.NoError(t, err)
	return raw
}

// altered is such an answer with another word in the manifest than NVIDIA
// signed, and without the digest that the service states beside it.
func altered(t *testing.T, id string) []byte {
	t.Helper()
	var resp rimServiceResponse
	require.NoError(t, json.Unmarshal(rimResponse(t, id), &resp))
	tag, err := base64.StdEncoding.DecodeString(resp.RIM)
	require.NoError(t, err)
	changed := strings.Replace(string(tag), `name="`, `name="not `, 1)
	require.NotEqual(t, string(tag), changed)
	raw, err := json.Marshal(rimServiceResponse{ID: id, RIM: base64.StdEncoding.EncodeToString([]byte(changed))})
	require.NoError(t, err)
	return raw
}

// A manifest that is kept and does not hold is asked for anew, once, and the
// new one is kept in its place. One of the service's own that does not hold is
// given to whoever asked, who says why it is not taken, and is not kept.
func TestRIMFetcher_OneThatDoesNotHoldIsAskedForAnew(t *testing.T) {
	srv, hits := rimServer(t)
	dir := t.TempDir()
	file := filepath.Join(dir, capturedDriverRIM+".json")
	f := &RIMFetcher{BaseURL: srv.URL + "/v1/rim/", CacheDir: dir, Client: srv.Client()}
	wrong := errors.New("it is of another version")
	holds := func(rim *RIM) error {
		if rim.ColloquialVersion != "595.71.05" {
			return wrong
		}
		return nil
	}
	require.NoError(t, os.WriteFile(file, rimResponse(t, capturedVBIOSRIM), 0o600))
	for range 2 {
		rim, err := f.Fetch(context.Background(), capturedDriverRIM, holds)
		require.NoError(t, err)
		require.Equal(t, "595.71.05", rim.ColloquialVersion)
		require.Equal(t, 1, *hits)
	}
	kept, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, rimResponse(t, capturedDriverRIM), kept)

	rim, err := f.Fetch(context.Background(), capturedVBIOSRIM, holds)
	require.NoError(t, err)
	require.Equal(t, "96.00.9F.00.04", rim.ColloquialVersion)
	require.Equal(t, 2, *hits)
	require.NoFileExists(t, filepath.Join(dir, capturedVBIOSRIM+".json"))

	f.BaseURL = noService
	require.NoError(t, os.WriteFile(file, rimResponse(t, capturedVBIOSRIM), 0o600))
	_, err = f.Fetch(context.Background(), capturedDriverRIM, holds)
	require.ErrorIs(t, err, ErrUnreachable)
	require.NotErrorIs(t, err, wrong, "of the vendor there is no word")
	require.ErrorContains(t, err, "; and the one in "+file+" is not taken: it is of another version")
}

// A refusal over a manifest names it, and says why it is not taken: the
// service's silence, and beside it, for this host alone, what is wrong with the
// one that is kept. It is the service's silence (ErrUnreachable) only where
// nothing else is wrong.
func TestAzureCGPUVerifier_SaysWhyAManifestIsNotTaken(t *testing.T) {
	ev, chain := azureCGPUCapturedEvidenceWithReport(t)
	device, _ := nvidiaRoots(t)
	gives := func(answer func(id string) []byte) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(answer(strings.TrimPrefix(r.URL.Path, "/")))
		}))
		t.Cleanup(srv.Close)
		return srv.URL + "/"
	}
	fails := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(fails.Close)
	hasNone := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(hasNone.Close)
	cutsOff := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("{"))
	}))
	t.Cleanup(cutsOff.Close)
	const silent = "nvidia: RIM service: a service the verifier needs could not be reached: "
	for name, tc := range map[string]struct {
		service string
		keep    func(file, id string) error // in place of the driver's manifest and the VBIOS's
		config  func(*AzureCGPUVerifierConfig)
		because map[string]string // by the manifest
		kept    string            // of the one that is kept: %s is its file
		silence bool
	}{
		"the service does not answer": {service: noService, because: map[string]string{"": silent + "Get "}, silence: true},
		"the service fails":           {service: fails.URL + "/", because: map[string]string{"": silent + "HTTP 502 for "}, silence: true},
		"the service has none":        {service: hasNone.URL + "/", because: map[string]string{"": "nvidia: RIM service: HTTP 404 for "}},
		"half an answer came":         {service: cutsOff.URL + "/", because: map[string]string{"": silent + "unexpected EOF"}, silence: true},
		"it is closed": {service: noService, keep: func(file, _ string) error { return os.Mkdir(file, 0o700) },
			because: map[string]string{"": silent}, kept: "read %s: is a directory", silence: true},
		"it is half a file": {service: noService, keep: func(file, _ string) error { return os.WriteFile(file, []byte("{"), 0o600) },
			because: map[string]string{"": silent}, kept: "nvidia: RIM service response: unexpected end of JSON input", silence: true},
		"it was altered": {service: noService, keep: func(file, id string) error { return os.WriteFile(file, altered(t, id), 0o600) },
			because: map[string]string{"": silent}, kept: "nvidia: RIM signature does not verify: ", silence: true},
		"the service's was altered": {service: gives(func(id string) []byte { return altered(t, id) }),
			because: map[string]string{"": "nvidia: RIM signature does not verify: "}},
		"the service's is of another version": {service: gives(func(string) []byte { return rimResponse(t, capturedDriverRIM) }),
			because: map[string]string{capturedVBIOSRIM: "the manifest is for 595.71.05, the report names 96.00.9F.00.04"}},
		"they are not signed under the root of the policy": {service: gives(func(id string) []byte { return rimResponse(t, id) }),
			config:  func(c *AzureCGPUVerifierConfig) { c.NVIDIARIMRootPEM = certPEM(device.Raw) },
			because: map[string]string{"": "nvidia: RIM certificate chain: "}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for _, id := range []string{capturedDriverRIM, capturedVBIOSRIM} {
				if tc.keep != nil {
					require.NoError(t, tc.keep(filepath.Join(dir, id+".json"), id))
				}
			}
			own := func(c *AzureCGPUVerifierConfig) {
				c.GPUEvaluation, c.RIMServiceURL, c.RIMCacheDir = GPUEvaluationOwn, tc.service, dir
				if tc.config != nil {
					tc.config(c)
				}
			}
			_, err := azureCGPUCapturedVerifier(t, chain, own).Verify(ev, Nonce(azureCGPUCaptureNonce))
			requireIntegrityErr(t, err, "azure-cgpu: GPU 0, own evaluation: nvidia: manifest NV_GPU_")
			require.Equal(t, tc.silence, errors.Is(err, ErrUnreachable), err)
			peers := shared_errors.ForPeer(err)
			require.NotContains(t, peers, dir)
			for _, id := range []string{capturedDriverRIM, capturedVBIOSRIM} {
				because, named := tc.because[id]
				if !named {
					because, named = tc.because[""]
				}
				if !named {
					require.NotContains(t, err.Error(), id)
					continue
				}
				require.Contains(t, peers, "nvidia: manifest "+id+": "+because)
				if tc.kept != "" {
					file := filepath.Join(dir, id+".json")
					require.Contains(t, err.Error(), "; and the one in "+file+" is not taken: "+strings.Replace(tc.kept, "%s", file, 1))
				}
			}

			// Beside a report that is not what NVIDIA's chip signed the service's
			// silence is no reason to look at the evidence once more.
			var env azureCGPUEvidence
			require.NoError(t, json.Unmarshal(ev, &env))
			env.GPUEvidence[0].Report[60] ^= 0x01
			tampered, merr := json.Marshal(env)
			require.NoError(t, merr)
			_, err = azureCGPUCapturedVerifier(t, chain, own).Verify(tampered, Nonce(azureCGPUCaptureNonce))
			require.ErrorContains(t, err, "nvidia: manifest NV_GPU_")
			require.NotErrorIs(t, err, ErrUnreachable)
		})
	}
}

// The same of the responder that says whether a certificate is revoked.
func TestAzureCGPUVerifier_SaysWhyThereIsNoWordOnRevocation(t *testing.T) {
	ev, chain := azureCGPUCapturedEvidenceWithReport(t)
	srv, _ := rimServer(t)
	dir := t.TempDir()
	gpus := capturedGPUChain(t)
	for _, cert := range gpus[1 : len(gpus)-1] {
		require.NoError(t, os.Mkdir(filepath.Join(dir, OCSPCacheName(cert)), 0o700))
	}
	v := azureCGPUCapturedVerifier(t, chain, func(c *AzureCGPUVerifierConfig) {
		c.GPUEvaluation, c.RIMServiceURL, c.RIMCacheDir, c.GPURevocation = GPUEvaluationOwn, srv.URL+"/v1/rim/", dir, GPURevocationOCSP
	})
	v.gpuEval.OCSP.Client = noNetworkClient
	_, err := v.Verify(ev, Nonce(azureCGPUCaptureNonce))
	requireIntegrityErr(t, err, "azure-cgpu: GPU 0, own evaluation: nvidia: revocation: GH100 A01 GSP BROM: error: nvidia: ocsp ")
	require.ErrorIs(t, err, ErrUnreachable)
	require.ErrorContains(t, err, "; and the one in "+dir)
	peers := shared_errors.ForPeer(err)
	require.NotContains(t, peers, dir)
	require.Contains(t, peers, "no network in this test")

	limits := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Body: http.NoBody}, nil
	})}
	v.gpuEval.OCSP.Client = limits
	_, err = v.Verify(ev, Nonce(azureCGPUCaptureNonce))
	require.ErrorIs(t, err, ErrUnreachable)
	require.ErrorContains(t, err, "a service the verifier needs could not be reached: HTTP 429")

	// A responder that has no such answer, or gives what is none, has spoken.
	for status, said := range map[int]string{http.StatusNotFound: ": HTTP 404; and the one in ", http.StatusOK: ": asn1: "} {
		says := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte("no answer"))
		}))
		v.gpuEval.OCSP.Client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return http.Get(says.URL) //nolint:noctx // the address is this test's own
		})}
		_, err = v.Verify(ev, Nonce(azureCGPUCaptureNonce))
		requireIntegrityErr(t, err, "nvidia: revocation: ")
		require.ErrorContains(t, err, said)
		require.NotErrorIs(t, err, ErrUnreachable, "HTTP %d", status)
		says.Close()
	}
}

// NVIDIA's keys: whoever gave none is named, and the ones that are kept and do
// not hold beside it.
func TestNRASKeys_SaysWhyThereAreNone(t *testing.T) {
	hasNone := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(hasNone.Close)
	dir := t.TempDir()
	file := filepath.Join(dir, "nras-jwks.json")
	keys := &nrasJWKS{url: hasNone.URL, dir: dir, get: nrasHTTPGet}
	_, err := keys.load(false)
	require.EqualError(t, err, "fetch JWKS: NVIDIA returned HTTP 404 for "+hasNone.URL)
	_, err = httpGet(hasNone.URL)
	require.EqualError(t, err, "AMD KDS returned HTTP 404 for "+hasNone.URL)
	require.NoError(t, os.Mkdir(file, 0o700))
	_, err = keys.load(false)
	require.EqualError(t, err, "fetch JWKS: NVIDIA returned HTTP 404 for "+hasNone.URL+"; and the one in "+file+" is not taken: read "+file+": is a directory")
	keys.get = nil
	_, err = keys.load(false)
	require.EqualError(t, err, "no JWKS cached and no network; and the one in "+file+" is not taken: read "+file+": is a directory")
}

// The evaluation's record says of a manifest what was found of the one it goes
// by. One that is kept and does not hold is not gone by where the service is
// silent: of that the record has the reason alone.
func TestGPUEvaluator_TheRecordOfAManifestThatIsNotTaken(t *testing.T) {
	report, chainPEM, nonce := readEvidence(t, "gpu0-attestation-report.bin"), readEvidence(t, "gpu0-cert-chain.pem"), capturedNonce(t)
	device, rimRoot := nvidiaRoots(t)
	srv, _ := rimServer(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, capturedDriverRIM+".json"), altered(t, capturedDriverRIM), 0o600))
	goesBy := func(service, dir string, root *x509.Certificate) RIMStatus {
		return (&GPUEvaluator{DeviceRoot: device, RIMRoot: root, Now: func() time.Time { return captureTime },
			RIMs: &RIMFetcher{BaseURL: service, CacheDir: dir}}).Evaluate(context.Background(), report, chainPEM, nonce).DriverRIM
	}
	silent := goesBy(noService, dir, rimRoot)
	require.Contains(t, silent.Error, " is not taken: nvidia: RIM signature does not verify: ")
	require.Equal(t, RIMStatus{ID: capturedDriverRIM, Error: silent.Error}, silent)

	none := (&GPUEvaluator{DeviceRoot: device, RIMRoot: rimRoot, Now: func() time.Time { return captureTime }}).Evaluate(context.Background(), report, chainPEM, nonce).DriverRIM
	require.Equal(t, RIMStatus{ID: capturedDriverRIM, Error: "no RIM source configured"}, none)

	other := goesBy(srv.URL+"/v1/rim/", t.TempDir(), device)
	require.Contains(t, other.Error, "nvidia: RIM certificate chain: ")
	require.True(t, other.Fetched && other.VersionMatch)
	require.False(t, other.ChainVerified || other.SignatureVerified)
}

// Why a certificate's status is not good, whoever said so.
func TestOCSPStatus_Why(t *testing.T) {
	bad := errors.New("it is late")
	st := OCSPStatus{Status: "unasked"}.fails(bad)
	require.Equal(t, "error", st.Status)
	require.Equal(t, "it is late", st.Error)
	require.ErrorIs(t, st.why(), bad)
	require.EqualError(t, OCSPStatus{Status: "revoked", Error: "revoked at noon"}.why(), "revoked at noon")
}

// What is wrong with evidence is told of all that is wrong with it, and is no
// silence of a service where one of the things is another.
func TestFaults(t *testing.T) {
	silent := fmt.Errorf("NVIDIA: %w", ErrUnreachable)
	bad := errors.New("the signature is wrong")
	require.EqualError(t, faults{silent, bad}, silent.Error()+"; the signature is wrong")
	require.ErrorIs(t, faults{silent}, ErrUnreachable)
	require.ErrorIs(t, faults{silent, silent}, ErrUnreachable)
	require.NotErrorIs(t, faults{silent, bad}, ErrUnreachable)
	require.NotErrorIs(t, faults{bad, silent}, ErrUnreachable)
	require.NotErrorIs(t, faults{}, ErrUnreachable)
	require.NotErrorIs(t, faults{silent}, bad)
}

// pcsSigner signs documents as Intel's PCS serves them, under a root of the
// test's own.
func pcsSigner(t *testing.T) (rootPEM []byte, sign func(key, inner string) pcsDocument) {
	t.Helper()
	rootKey, root := selfSignedCA(t, "my root")
	signKey, signing := issuedCert(t, "TCB signing", root, rootKey, false, nil)
	return certPEM(root.Raw), func(key, inner string) pcsDocument {
		return signedPCS(t, key, inner, signKey, certPEM(signing.Raw, root.Raw))
	}
}

func signedPCS(t *testing.T, key, inner string, signer *ecdsa.PrivateKey, chain []byte) pcsDocument {
	t.Helper()
	h := sha256.Sum256([]byte(inner))
	r, s, err := ecdsa.Sign(rand.Reader, signer, h[:])
	require.NoError(t, err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return pcsDocument{Body: []byte(`{"` + key + `":` + inner + `,"signature":"` + hex.EncodeToString(sig) + `"}`), IssuerChain: chain}
}

// A newer document of Intel's that somebody carries into the directory is taken
// at the next handshake, though the one in memory is good for weeks. What
// Intel says of the platforms by then counts: the later evaluation, and of one
// evaluation the later document. One that is older, or that does not hold,
// changes nothing; and what was taken stays taken, also with its file gone.
func TestPCSClient_TakesTheNewerDocumentThatIsCarriedIn(t *testing.T) {
	rootPEM, sign := pcsSigner(t)
	now := time.Now().UTC().Truncate(time.Second)
	document := func(evaluation, issuedDaysAgo int) pcsDocument {
		return sign("tcbInfo", fmt.Sprintf(`{"id":"TDX","version":3,"fmspc":"00806F050000","tcbLevels":[{"tcbStatus":"UpToDate"}],"tcbEvaluationDataNumber":%d,"issueDate":"%s","nextUpdate":"%s"}`,
			evaluation, now.AddDate(0, 0, -issuedDaysAgo).Format(time.RFC3339), now.AddDate(0, 0, 30-issuedDaysAgo).Format(time.RFC3339)))
	}
	asked := 0
	prev := tdxPCSGet
	t.Cleanup(func() { tdxPCSGet = prev })
	tdxPCSGet = func(string) (pcsDocument, error) { asked++; return document(17, 10), nil }
	c := pcsClient{cache: &pcsCache{dir: t.TempDir()}, rootOverride: rootPEM, now: func() time.Time { return now }}
	file := c.cache.path("tdx-tcb-00806f050000")
	carry := func(d pcsDocument) {
		require.NoError(t, errors.Join(os.WriteFile(file, d.Body, 0o600), os.WriteFile(strings.TrimSuffix(file, ".json")+".issuer-chain.pem", d.IssuerChain, 0o600)))
	}
	goesBy := func(evaluation, issuedDaysAgo int, when string) {
		t.Helper()
		info, err := c.tcbInfo([6]byte{0x00, 0x80, 0x6f, 0x05, 0, 0})
		require.NoError(t, err, when)
		require.Equal(t, evaluation, info.TCBEvaluationDataNumber, when)
		require.True(t, info.IssueDate.Equal(now.AddDate(0, 0, -issuedDaysAgo)), "%s: issued %s", when, info.IssueDate)
	}
	goesBy(17, 10, "from Intel")
	carry(document(17, 12))
	goesBy(17, 10, "an older one was carried in")
	carry(document(17, 3))
	goesBy(17, 3, "a newer one")
	carry(document(18, 20))
	goesBy(18, 20, "one of a later evaluation, though issued earlier")
	carry(document(17, 1))
	goesBy(18, 20, "one of the evaluation before, though issued later")
	broken := document(19, 1)
	broken.Body = []byte(strings.Replace(string(broken.Body), "UpToDate", "OutOfDate", 1))
	carry(broken)
	goesBy(18, 20, "one that was altered")
	carry(document(19, 40))
	goesBy(18, 20, "one that is past its time")
	require.NoError(t, os.Remove(file))
	goesBy(18, 20, "none")
	require.Equal(t, 1, asked, "Intel is asked only where there is none")
}

// What a site's caches hold is told as whoever verifies takes it: of a document
// that is within its time and does not hold, that it is no use.
func TestCacheStatus_ADocumentThatDoesNotHold(t *testing.T) {
	pcs, rims, now := tdxCacheDir(t), t.TempDir(), captureTime
	keep := func(id string, raw []byte) {
		require.NoError(t, os.WriteFile(filepath.Join(rims, id+".json"), raw, 0o600))
	}
	keep(capturedDriverRIM, rimResponse(t, capturedDriverRIM))
	keep(capturedVBIOSRIM, altered(t, capturedVBIOSRIM))
	keep("half", []byte("{"))
	status := func(dirs CacheDirs, at time.Time) map[string]CacheEntry {
		of := map[string]CacheEntry{}
		for _, e := range CacheStatus(dirs, at) {
			of[e.File] = e
		}
		return of
	}
	of := status(CacheDirs{RIM: rims}, now)
	require.Len(t, of, 3)
	good := of[capturedDriverRIM+".json"]
	require.True(t, good.Current, good.Note)
	require.Equal(t, "of version 595.71.05", good.Note)
	require.Equal(t, "2028-04-23", good.NotAfter.UTC().Format(time.DateOnly), "until the first of its certificates runs out")
	require.False(t, good.NotBefore.IsZero())
	for file, says := range map[string]string{
		capturedVBIOSRIM + ".json": "of version 96.00.9F.00.04; the verifier asks for it again: nvidia: RIM signature does not verify: ",
		"half.json":                "not a RIM manifest: the verifier asks for it again: nvidia: RIM service response: unexpected end of JSON input",
	} {
		require.False(t, of[file].Current, file)
		require.True(t, strings.HasPrefix(of[file].Note, says), of[file].Note)
	}
	of = status(CacheDirs{RIM: rims}, good.NotAfter.Add(time.Second))
	require.False(t, of[capturedDriverRIM+".json"].Current)
	require.Contains(t, of[capturedDriverRIM+".json"].Note, "the verifier asks for it again: nvidia: RIM certificate chain: ")

	// Under a root of the policy's own it is that one that counts, and none does
	// where that one cannot be read.
	device, rimRoot := nvidiaRoots(t)
	root := filepath.Join(t.TempDir(), "root.pem")
	for _, tc := range []struct {
		pem     []byte
		current bool
		says    string // of the root itself
	}{
		{certPEM(rimRoot.Raw), true, ""},
		{certPEM(device.Raw), false, ""},
		{nil, false, "no root for the manifests: open " + root + ": no such file or directory"},
		{[]byte{}, false, "no root for the manifests: not a PEM certificate"},
	} {
		require.NoError(t, os.RemoveAll(root))
		if tc.pem != nil {
			require.NoError(t, os.WriteFile(root, tc.pem, 0o600))
		}
		of = status(CacheDirs{RIM: rims, RIMRoot: root}, now)
		require.Equal(t, tc.current, of[capturedDriverRIM+".json"].Current, of[capturedDriverRIM+".json"].Note)
		require.Equal(t, tc.says, of["root.pem"].Note)
		require.False(t, of["root.pem"].Current)
	}
	require.Empty(t, CacheStatus(CacheDirs{RIM: t.TempDir(), RIMRoot: filepath.Join(root, "none")}, now), "an empty cache is not told of")
	one := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(one, capturedDriverRIM+".json"), rimResponse(t, capturedDriverRIM), 0o600))
	require.Contains(t, status(CacheDirs{RIM: one, RIMRoot: filepath.Join(root, "none")}, now)["none"].Note, "no root for the manifests: ", "of one with a single manifest it is told")

	files, err := filepath.Glob(filepath.Join(pcs, "*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, e := range CacheStatus(CacheDirs{PCS: pcs}, tdxCaptureTime) {
		require.True(t, e.Current, "%+v", e)
		require.Empty(t, e.Note)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(file, []byte(strings.Replace(string(raw), `"version":`, `"version": `, 1)), 0o600))
	}
	entries := CacheStatus(CacheDirs{PCS: pcs}, tdxCaptureTime)
	require.Len(t, entries, len(files))
	for _, e := range entries {
		require.False(t, e.Current, "%+v", e)
		require.Equal(t, "the verifier will not use it: PCS document's signature does not verify under the Intel TCB signing certificate", e.Note)
	}
}

// Of several certificates all are good from the latest beginning to the first
// end, in whatever order they come.
func TestAllGood(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }
	for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		of := []*x509.Certificate{{NotBefore: day(1), NotAfter: day(31)}, {NotBefore: day(9), NotAfter: day(30)}, {NotBefore: day(2), NotAfter: day(20)}}
		from, to := allGood([]*x509.Certificate{of[order[0]], of[order[1]], of[order[2]]})
		require.Equal(t, day(9), from, "%v", order)
		require.Equal(t, day(20), to, "%v", order)
	}
	from, to := allGood(nil)
	require.True(t, from.IsZero() && to.IsZero())
}

// A clock may go up to five minutes behind Intel's: what was issued meanwhile
// is taken. It is good until the moment of its next update, and not in it.
func TestPCSDates_Current(t *testing.T) {
	of := datesOf([]byte(`{"issueDate":"2026-09-16T03:00:00Z","nextUpdate":"2026-10-16T03:00:00Z"}`))
	for at, good := range map[string]bool{
		"2026-09-16T02:54:59Z": false, "2026-09-16T02:55:00Z": true,
		"2026-10-16T02:59:59Z": true, "2026-10-16T03:00:00Z": false,
	} {
		now, err := time.Parse(time.RFC3339, at)
		require.NoError(t, err)
		require.Equal(t, good, of.current(now), at)
	}
}
