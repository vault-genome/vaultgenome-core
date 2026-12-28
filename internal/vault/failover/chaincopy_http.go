// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
)

// A machine of a re-dealing gives the copies of the chains it tends to the
// others (ADR 0042, decision 6: what one holder of a copy of an outbox may
// give another; decision 8, under the operator's next policy). Everything
// given authenticates itself — a policy under the operator's key, a seal
// record and a heartbeat under the key of the sentinel that policy names —,
// so who gives it does not matter: a machine that holds a chain before its
// policy for the records alone takes it from the dealers of a re-dealing
// that deals it that chain's generations (ChainRecords).
const (
	ChainsPath = "/v1/custody/chains"
	ChainPath  = "/v1/custody/chain"
)

// maxChainsBytes bounds what a machine says of the chains it keeps a copy
// of; maxChains and maxChainFiles what it may name.
const (
	maxChainsBytes = 1 << 20
	maxChains      = 64
	maxChainFiles  = 4096
)

// ChainFiles is one chain a machine keeps a copy of, by its sentinel, and
// the files of it the machine gives (ChainCopy.Files).
type ChainFiles struct {
	Sentinel string   `json:"sentinel"`
	Files    []string `json:"files"`
}

// Chains asks a machine which chains it keeps a copy of, and the files of
// each it gives.
func (c HTTPCarrier) Chains(ctx context.Context, to Custodian) ([]ChainFiles, error) {
	raw, err := c.do(ctx, http.MethodGet, to.Endpoint, ChainsPath, nil, nil, maxChainsBytes)
	if err != nil {
		return nil, err
	}
	var list struct {
		Chains []ChainFiles `json:"chains"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("failover: what %s says of the chains it keeps does not decode: %w", to.SigningKeyID, err)
	}
	if len(list.Chains) > maxChains {
		return nil, fmt.Errorf("failover: %s names %d chains; at most %d are taken", to.SigningKeyID, len(list.Chains), maxChains)
	}
	for _, ch := range list.Chains {
		if len(ch.Files) > maxChainFiles {
			return nil, fmt.Errorf("failover: %s names %d files of the chain of %s; at most %d are taken", to.SigningKeyID, len(ch.Files), ch.Sentinel, maxChainFiles)
		}
	}
	return list.Chains, nil
}

// ChainFile asks a machine for one file of its copy of a sentinel's chain.
func (c HTTPCarrier) ChainFile(ctx context.Context, to Custodian, sentinelID, name string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, to.Endpoint, ChainPath, url.Values{"sentinel": {sentinelID}, "name": {name}}, nil, maxChainFileBytes)
}

// ServeChains says which chains this machine keeps a copy of, and the files
// of each it gives.
func (c *ChainCopy) ServeChains(w http.ResponseWriter, _ *http.Request) {
	ids, err := c.Chains()
	if err != nil {
		unserved(w, "which chains it keeps a copy of", err, c.Unserved)
		return
	}
	list := struct {
		Chains []ChainFiles `json:"chains"`
	}{Chains: []ChainFiles{}}
	for _, sid := range ids {
		files, err := c.Files(sid)
		if err != nil {
			unserved(w, "which chains it keeps a copy of", err, c.Unserved)
			return
		}
		list.Chains = append(list.Chains, ChainFiles{Sentinel: sid, Files: files})
	}
	raw, err := json.Marshal(list)
	if err != nil {
		unserved(w, "which chains it keeps a copy of", err, c.Unserved)
		return
	}
	answer(w, raw)
}

// ServeChain gives one file of this machine's copy of a sentinel's chain.
//
//	400  the sentinel or the name names no such file
//	404  the copy holds none
//	500  this machine cannot give what its copy holds
func (c *ChainCopy) ServeChain(w http.ResponseWriter, r *http.Request) {
	sentinelID, name := r.URL.Query().Get("sentinel"), r.URL.Query().Get("name")
	if err := c.gives(sentinelID, name); err != nil {
		refuse(w, http.StatusBadRequest, err)
		return
	}
	raw, err := c.File(sentinelID, name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		refuse(w, http.StatusNotFound, errors.New("failover: this machine's copy holds no such file"))
	case err != nil:
		unserved(w, "a file of its copy of a chain", fmt.Errorf("of the chain of %s: %w", sentinelID, err), c.Unserved)
	default:
		answer(w, raw)
	}
}
