// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// AMD KDS answers bursts with HTTP 429. The verifier waits it out a few
// times (honouring Retry-After) and then fails closed.
func TestHTTPGet_WaitsOutKDSRateLimiting(t *testing.T) {
	withRealSEVParse(t) // serialises with tests that swap package vars
	var waits []time.Duration
	origSleep := kdsSleep
	kdsSleep = func(d time.Duration) { waits = append(waits, d) }
	t.Cleanup(func() { kdsSleep = origSleep })

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) <= 2 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("vcek-der"))
	}))
	defer srv.Close()

	body, err := httpGet(srv.URL)
	require.NoError(t, err)
	require.Equal(t, "vcek-der", string(body))
	require.Equal(t, []time.Duration{3 * time.Second, 3 * time.Second}, waits)

	// Still limited after every attempt: fail closed, naming the status.
	waits = nil
	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer limited.Close()
	_, err = httpGet(limited.URL)
	require.ErrorContains(t, err, "HTTP 429")
	require.Equal(t, []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}, waits, "four times in all")

	// Other failures are not retried.
	waits = nil
	missing := httptest.NewServer(http.NotFoundHandler())
	defer missing.Close()
	_, err = httpGet(missing.URL)
	require.ErrorContains(t, err, "HTTP 404")
	require.Empty(t, waits)
}

// A certificate that could not be fetched because AMD KDS did not answer —
// no connection, an error of its own, or still limited or unavailable
// after every attempt — is not a certificate AMD says there is none of.
// The first is marked ErrUnreachable, down to the verifier's refusal: the
// Evidence was neither found good nor found bad, and whoever acts on "does
// not verify" tells the two apart.
func TestHTTPGet_MarksWhatCouldNotBeReached(t *testing.T) {
	withRealSEVParse(t) // serialises with tests that swap package vars
	origSleep := kdsSleep
	kdsSleep = func(time.Duration) {}
	t.Cleanup(func() { kdsSleep = origSleep })

	answers := func(status int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	closed := gone.URL
	gone.Close()
	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "10")
		_, _ = w.Write([]byte("abc"))
	}))
	t.Cleanup(short.Close)
	for name, tc := range map[string]struct {
		url         string
		unreachable bool
	}{
		"nothing listens":                     {closed, true},
		"an answer cut short":                 {short.URL, true},
		"no address":                          {"http://[::1", false},
		"limited after every attempt":         {answers(http.StatusTooManyRequests), true},
		"unavailable after every attempt":     {answers(http.StatusServiceUnavailable), true},
		"an error of the service's own":       {answers(http.StatusInternalServerError), true},
		"a gateway that reached nothing":      {answers(http.StatusBadGateway), true},
		"no such certificate":                 {answers(http.StatusNotFound), false},
		"a request the service does not take": {answers(http.StatusBadRequest), false},
	} {
		_, err := httpGet(tc.url)
		require.Error(t, err, name)
		require.Equal(t, tc.unreachable, errors.Is(err, ErrUnreachable), "%s: %v", name, err)
	}

	// AMD asks who is asking.
	var agent string
	named := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { agent = r.UserAgent() }))
	t.Cleanup(named.Close)
	_, err := httpGet(named.URL)
	require.NoError(t, err)
	require.Equal(t, "vault-genome (+https://github.com/vault-genome/vaultgenome-core)", agent)

	// Through a verifier: the refusal is of the class it was, and carries
	// the mark when the service did not answer, and not when it answered
	// that there is no such certificate.
	fetch := amdKDSGetVCEKFor
	t.Cleanup(func() { amdKDSGetVCEKFor = fetch })
	nonce := Nonce("a thirty-two byte challenger nonce!")
	measurement := bytes.Repeat([]byte{0xA5}, 48)
	v, err := NewGCPSEVVerifier(nil, Measurement(measurement), GCPSEVVerifierConfig{AMDRootPEM: amdFixtureChain(t, "Milan")})
	require.NoError(t, err)
	amdKDSGetVCEKFor = func(string, *sevSNPReport) ([]byte, error) { return httpGet(closed) }
	_, err = v.Verify(sevReport(nonce, measurement), nonce)
	requireIntegrityErr(t, err, "fetch VCEK")
	require.ErrorIs(t, err, ErrUnreachable)
	amdKDSGetVCEKFor = func(string, *sevSNPReport) ([]byte, error) {
		return httpGet(answers(http.StatusNotFound))
	}
	_, err = v.Verify(sevReport(nonce, measurement), nonce)
	requireIntegrityErr(t, err, "fetch VCEK")
	require.NotErrorIs(t, err, ErrUnreachable)
}

func TestKDSBackoff(t *testing.T) {
	t.Parallel()
	require.Equal(t, 2*time.Second, kdsBackoff(1, ""))
	require.Equal(t, 4*time.Second, kdsBackoff(2, "soon"))
	require.Equal(t, 7*time.Second, kdsBackoff(1, "7"))
	require.Zero(t, kdsBackoff(1, "0"))
	require.Equal(t, 20*time.Second, kdsBackoff(1, "3600"))
	require.Equal(t, 20*time.Second, kdsBackoff(10, ""))
}

// A one-shot verifier (a fresh process per restore) asks KDS once per chip
// and TCB; later runs read the certificate back from VCEKCacheDir.
func TestVCEKOf_DiskCacheSparesKDS(t *testing.T) {
	teeFakeMu.Lock()
	t.Cleanup(teeFakeMu.Unlock)
	stubAMD(t, true)
	fetches, get := 0, amdKDSGetVCEKFor
	amdKDSGetVCEKFor = func(url string, report *sevSNPReport) ([]byte, error) {
		fetches++
		return get(url, report)
	}
	dir := filepath.Join(t.TempDir(), "vcek")
	nonce := Nonce("a thirty-two byte challenger nonce!")
	measurement := bytes.Repeat([]byte{0xA5}, 48)
	verified := func(raw []byte) {
		v, err := NewGCPSEVVerifier(nil, Measurement(measurement), GCPSEVVerifierConfig{AMDRootPEM: amdFixtureChain(t, "Genoa"), VCEKCacheDir: dir})
		require.NoError(t, err)
		_, err = v.Verify(raw, nonce)
		require.NoError(t, err)
	}
	raw := sevReport(nonce, measurement)
	stampSEVReportAtFloors(raw, 0x19, 0x11, 0x01)
	verified(raw)
	require.Equal(t, 1, fetches)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "one certificate file, no temporary leftovers")
	verified(raw) // "the next process"
	require.Equal(t, 1, fetches, "the cached certificate was used")

	raw[sevOffReportedTCB]++ // another TCB is another certificate
	verified(raw)
	require.Equal(t, 2, fetches)
}

// A question to the service has forty seconds, each time it is put, and no
// answer's connection stays open.
func TestHTTPGet_EndsAndLeavesNothingOpen(t *testing.T) {
	withRealSEVParse(t) // serialises with tests that swap package vars
	origin, sleep := http.DefaultTransport, kdsSleep
	t.Cleanup(func() { http.DefaultTransport, kdsSleep = origin, sleep })
	kdsSleep = func(time.Duration) {}
	says := []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusOK}
	asked, closed := 0, 0
	http.DefaultTransport = answers(func(r *http.Request) (*http.Response, error) {
		until, ends := r.Context().Deadline()
		require.True(t, ends)
		require.Equal(t, 40*time.Second, time.Until(until))
		asked++
		return &http.Response{StatusCode: says[asked-1], Body: counted{strings.NewReader("a certificate"), &closed}}, nil
	})
	synctest.Test(t, func(t *testing.T) {
		got, err := httpGet("https://kds.example.test/")
		require.NoError(t, err)
		require.Equal(t, "a certificate", string(got))
		require.Equal(t, []int{3, 3}, []int{asked, closed})
	})
}

type counted struct {
	io.Reader
	closed *int
}

func (c counted) Close() error {
	*c.closed++
	return nil
}

type answers func(*http.Request) (*http.Response, error)

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

// Where the operator names no server, the chip's certificate and the chains above it are
// asked of AMD's own, by the paths AMD serves them under; a mirror is asked by the same.
func TestKDS_IsAMDsWhereTheOperatorNamesNone(t *testing.T) {
	withRealSEVParse(t) // serialises with tests that swap package vars
	origin := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = origin })
	var asked []string
	http.DefaultTransport = answers(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.String())
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("a certificate"))}, nil
	})
	report := parseRaw(t, milanAtFloor().bytes())
	for named, at := range map[string]string{"": "https://kdsintf.amd.com", "https://kds.example.test": "https://kds.example.test"} {
		asked = nil
		for _, get := range []func() ([]byte, error){
			func() ([]byte, error) { return realAMDKDSGetVCEKFor(named, report) },
			func() ([]byte, error) { return realAMDKDSGetCertChainFor(named, "Genoa") },
			func() ([]byte, error) { return realAMDKDSGetVLEKCertChainFor(named, "Turin") },
		} {
			got, err := get()
			require.NoError(t, err)
			require.Equal(t, "a certificate", string(got))
		}
		require.Equal(t, []string{
			at + "/vcek/v1/Milan/" + strings.Repeat("11", 64) + "?blSPL=4&snpSPL=31&teeSPL=0&ucodeSPL=225",
			at + "/vcek/v1/Genoa/cert_chain",
			at + "/vlek/v1/Turin/cert_chain",
		}, asked)
	}
}
