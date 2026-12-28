// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// A custodian asks another machine of its set at the endpoint the
// operator's policy names, and nowhere else: an answer that sends it to
// another address is that machine's answer, with its status, and nothing
// is asked of the other address. Followed, a redirect had a custodian make
// requests — a question for a key, the fetch of a parcel — to whatever
// address a machine of the set, or whoever answers in its place, chose.
func TestCustodianHost_ThePeerClientFollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer other.Close()
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, status)
		}))
		ca := filepath.Join(t.TempDir(), "ca.pem")
		require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw}), 0o600))
		client, err := peerClient(CustodianHostConfig{PeerCA: ca})
		require.NoError(t, err)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req, err := http.NewRequest(method, peer.URL+"/v1/custody/heard", nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			require.NoError(t, err)
			require.Equal(t, status, resp.StatusCode, "%s: the answer of the endpoint itself", method)
			require.NoError(t, resp.Body.Close())
		}
		peer.Close()
	}
	require.Zero(t, elsewhere.Load(), "requests made to the address the peer client was sent to")
}
