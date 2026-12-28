// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// What a verifier keeps on disk so that it need not ask a vendor again:
// the VCEKs AMD KDS gave it (one DER per CHIP_ID and TCB), the TCB
// info and QE identity it fetched from Intel PCS (each with the issuer
// chain it came with), NVIDIA's NRAS key set, the RIM manifests and the
// OCSP answers. Every cached document is checked on use exactly like a
// fresh one — a cache is never trusted on its own — and the ones with a
// validity period stop being used once it ends. CacheStatus reads those
// directories and says what is there and until when, so an operator of
// a host without a route to the vendors (an air-gapped site) can fill
// the caches while connected and know when to fill them again.

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

// CacheDirs names the directories a verifier reads before it asks a
// vendor. An empty field means the verifier has no such cache.
type CacheDirs struct {
	// VCEK is GCPSEVVerifierConfig.VCEKCacheDir / AzureCGPUVerifierConfig.VCEKCacheDir.
	VCEK string
	// PCS is GCPTDXVerifierConfig.PCSCacheDir.
	PCS string
	// NRAS is AzureCGPUVerifierConfig.NRASCacheDir.
	NRAS string
	// RIM is AzureCGPUVerifierConfig.RIMCacheDir: the RIM manifests and,
	// beside them, the OCSP answers.
	RIM string
	// RIMRoot is the file of the root that the manifests are held to in place
	// of NVIDIA's (gpu_policy.nvidia_rim_root_path), where a policy names one.
	RIMRoot string
}

// The kinds of cached document CacheStatus reports.
const (
	CacheKindVCEK     = "vcek"
	CacheKindPCS      = "pcs"
	CacheKindNRASJWKS = "nras-jwks"
	CacheKindRIM      = "rim"
	CacheKindOCSP     = "ocsp"
)

// CacheEntry is one cached document and how long it is good for.
type CacheEntry struct {
	Kind    string `json:"kind"`
	Dir     string `json:"dir"`
	File    string `json:"file"`
	Subject string `json:"subject,omitempty"`
	// NotBefore and NotAfter bound the document's validity; a zero
	// NotAfter means the document does not expire by itself.
	NotBefore time.Time `json:"not_before,omitempty"`
	NotAfter  time.Time `json:"not_after,omitempty"`
	// Current is whether the verifier would use the document now. Intel's
	// documents and NVIDIA's manifests are held to their signatures for it;
	// of a chip's certificate it says that it is within its time.
	Current bool   `json:"current"`
	Note    string `json:"note,omitempty"`
}

// Path is the document's path on disk.
func (e CacheEntry) Path() string { return filepath.Join(e.Dir, e.File) }

// CacheStatus reads the cache directories and reports every document
// found, sorted by kind and file. A directory that does not exist is an
// empty cache, not an error; one that cannot be read is reported itself, and
// that and a file that does not parse as not current, with the reason.
func CacheStatus(dirs CacheDirs, now time.Time) []CacheEntry {
	var out []CacheEntry
	out = append(out, vcekCacheStatus(dirs.VCEK, now)...)
	out = append(out, pcsCacheStatus(dirs.PCS, now)...)
	out = append(out, nrasCacheStatus(dirs.NRAS)...)
	out = append(out, rimCacheStatus(dirs.RIM, dirs.RIMRoot, now)...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].File < out[j].File
	})
	return out
}

// EarliestExpiry is the soonest NotAfter among the entries that expire,
// and false when none does.
func EarliestExpiry(entries []CacheEntry) (time.Time, bool) {
	var earliest time.Time
	for _, e := range entries {
		if e.NotAfter.IsZero() {
			continue
		}
		if earliest.IsZero() || e.NotAfter.Before(earliest) {
			earliest = e.NotAfter
		}
	}
	return earliest, !earliest.IsZero()
}

// listDir lists a cache of a kind. What it reports by itself is a directory
// that cannot be read: nobody is told that such a cache is empty.
func listDir(kind, dir string) (files []os.DirEntry, out []CacheEntry) {
	if dir == "" {
		return nil, nil
	}
	files, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		out = append(out, CacheEntry{Kind: kind, Dir: dir, Note: "unreadable: " + err.Error()})
	}
	return files, out
}

// vcekCacheStatus: <chip id hex>-<tcb>.der, a certificate each; the azure
// families put the chip's product line before it.
func vcekCacheStatus(dir string, now time.Time) []CacheEntry {
	files, out := listDir(CacheKindVCEK, dir)
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".der") || strings.HasPrefix(f.Name(), ".") {
			continue
		}
		e := CacheEntry{Kind: CacheKindVCEK, Dir: dir, File: f.Name()}
		der, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			e.Note = "unreadable: " + err.Error()
			out = append(out, e)
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			e.Note = "not a certificate: " + err.Error()
			out = append(out, e)
			continue
		}
		e.Subject = cert.Subject.CommonName
		e.NotBefore, e.NotAfter = cert.NotBefore, cert.NotAfter
		e.Current = !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
		if key := strings.Split(strings.TrimSuffix(f.Name(), ".der"), "-"); len(key) > 1 && len(key[len(key)-2]) == 128 {
			e.Note = fmt.Sprintf("chip %s…, TCB %s", key[len(key)-2][:16], key[len(key)-1])
		}
		out = append(out, e)
	}
	return out
}

// pcsCacheStatus: <name>.json (the document as PCS served it) beside
// <name>.issuer-chain.pem; the inner object carries issueDate and
// nextUpdate.
func pcsCacheStatus(dir string, now time.Time) []CacheEntry {
	files, out := listDir(CacheKindPCS, dir)
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") || strings.HasPrefix(f.Name(), ".") {
			continue
		}
		name := strings.TrimSuffix(f.Name(), ".json")
		e := CacheEntry{Kind: CacheKindPCS, Dir: dir, File: f.Name()}
		body, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			e.Note = "unreadable: " + err.Error()
			out = append(out, e)
			continue
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(body, &top); err != nil {
			e.Note = "not a PCS document: " + err.Error()
			out = append(out, e)
			continue
		}
		var inner json.RawMessage
		var key string
		for _, k := range []string{"tcbInfo", "enclaveIdentity"} {
			if v, ok := top[k]; ok {
				inner, key = v, k
				break
			}
		}
		if inner == nil {
			e.Note = "not a PCS document: neither tcbInfo nor enclaveIdentity"
			out = append(out, e)
			continue
		}
		var meta struct {
			ID    string `json:"id"`
			FMSPC string `json:"fmspc"`
			pcsDates
		}
		if err := json.Unmarshal(inner, &meta); err != nil {
			e.Note = key + " does not decode: " + err.Error()
			out = append(out, e)
			continue
		}
		e.Subject = key + " " + meta.ID
		if meta.FMSPC != "" {
			e.Subject += " fmspc=" + strings.ToLower(meta.FMSPC)
		}
		e.NotBefore, e.NotAfter = meta.IssueDate, meta.NextUpdate
		chain, err := os.ReadFile(filepath.Join(dir, name+".issuer-chain.pem"))
		if err == nil {
			_, err = verifyPCSSignature(pcsDocument{Body: body, IssuerChain: chain}, key, nil, now)
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			e.Note = "issuer chain file missing (" + name + ".issuer-chain.pem): the verifier will not use it"
		case !meta.current(now):
			e.Note = "past nextUpdate: the verifier fetches it again"
		case err != nil:
			e.Note = "the verifier will not use it: " + err.Error()
		default:
			e.Current = true
		}
		out = append(out, e)
	}
	return out
}

// nrasCacheStatus: nras-jwks.json, NVIDIA's key set; it does not expire,
// the verifier refreshes it when a token names a key it lacks.
func nrasCacheStatus(dir string) []CacheEntry {
	files, out := listDir(CacheKindNRASJWKS, dir)
	for _, f := range files {
		if f.IsDir() || f.Name() != "nras-jwks.json" {
			continue
		}
		e := CacheEntry{Kind: CacheKindNRASJWKS, Dir: dir, File: f.Name(), Subject: "NRAS key set"}
		body, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			e.Note = "unreadable: " + err.Error()
			out = append(out, e)
			continue
		}
		var set struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) == 0 {
			e.Note = "not a key set"
			out = append(out, e)
			continue
		}
		e.Current = true
		e.Note = fmt.Sprintf("%d keys; a key set does not expire — the verifier refreshes it when a token names a key it lacks", len(set.Keys))
		out = append(out, e)
	}
	return out
}

// rimCacheStatus: <id>.json, a RIM manifest each, good for as long as the
// certificates it is signed under, and ocsp-<hash>.der, an OCSP answer each,
// good until its nextUpdate.
func rimCacheStatus(dir, rootFile string, now time.Time) []CacheEntry {
	files, out := listDir(CacheKindRIM, dir)
	root, err := parseNVIDIARoot(nil, NVIDIARIMRootPEM)
	if rootFile != "" {
		var own []byte
		if own, err = os.ReadFile(rootFile); err == nil {
			root, err = parseNVIDIARoot(own, "")
		}
	}
	if err != nil && len(files) > 0 {
		root = nil // the verifier does not start with it, and takes no other
		out = append(out, CacheEntry{Kind: CacheKindRIM, Dir: filepath.Dir(rootFile), File: filepath.Base(rootFile), Note: "no root for the manifests: " + err.Error()})
	}
	for _, f := range files {
		if f.IsDir() || strings.HasPrefix(f.Name(), ".") {
			continue
		}
		switch {
		case strings.HasPrefix(f.Name(), "ocsp-") && strings.HasSuffix(f.Name(), ".der"):
			e := CacheEntry{Kind: CacheKindOCSP, Dir: dir, File: f.Name()}
			der, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				e.Note = "unreadable: " + err.Error()
				out = append(out, e)
				continue
			}
			resp, err := ocsp.ParseResponse(der, nil)
			if err != nil {
				e.Note = "not an OCSP response: " + err.Error()
				out = append(out, e)
				continue
			}
			e.Subject = "serial " + resp.SerialNumber.Text(16)
			e.NotBefore, e.NotAfter = resp.ThisUpdate, resp.NextUpdate
			e.Current = !now.Before(resp.ThisUpdate) && (resp.NextUpdate.IsZero() || now.Before(resp.NextUpdate))
			e.Note = "status " + ocspStatusName(resp.Status)
			if !e.Current {
				e.Note += "; past nextUpdate: the verifier asks again"
			}
			out = append(out, e)
		case strings.HasSuffix(f.Name(), ".json"):
			e := CacheEntry{Kind: CacheKindRIM, Dir: dir, File: f.Name(), Subject: strings.TrimSuffix(f.Name(), ".json")}
			body, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				e.Note = "unreadable: " + err.Error()
				out = append(out, e)
				continue
			}
			rim, err := ParseRIMResponse(body)
			if err != nil {
				e.Note = "not a RIM manifest: the verifier asks for it again: " + err.Error()
				out = append(out, e)
				continue
			}
			e.NotBefore, e.NotAfter = allGood(rim.Certs)
			if err = VerifyRIMCertChain(rim, root, now); err == nil {
				err = VerifyRIMSignature(rim, now)
			}
			e.Current = err == nil
			e.Note = "of version " + rim.ColloquialVersion
			if err != nil {
				e.Note += "; the verifier asks for it again: " + err.Error()
			}
			out = append(out, e)
		}
	}
	return out
}

// allGood is the time in which every one of certs is good.
func allGood(certs []*x509.Certificate) (from, to time.Time) {
	for _, c := range certs {
		if c.NotBefore.After(from) {
			from = c.NotBefore
		}
		if to.IsZero() || c.NotAfter.Before(to) {
			to = c.NotAfter
		}
	}
	return from, to
}

func ocspStatusName(s int) string {
	switch s {
	case ocsp.Good:
		return "good"
	case ocsp.Revoked:
		return "revoked"
	default:
		return "unknown"
	}
}
