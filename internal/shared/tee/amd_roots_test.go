// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func amdFixtureChain(t *testing.T, product string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "amd", "kds-"+product+"-cert_chain.pem"))
	require.NoError(t, err)
	return b
}

// TestPinnedAMDRoots_MatchRecordedFingerprints: the embedded certificates
// parse, are self-signed roots named for their product line, and hash to
// the fingerprints recorded from three sources (testdata/amd/README.md).
func TestPinnedAMDRoots_MatchRecordedFingerprints(t *testing.T) {
	t.Parallel()
	roots, err := pinnedAMDRoots()
	require.NoError(t, err)
	require.Len(t, roots, len(AMDProducts))
	for i, r := range roots {
		require.Equal(t, AMDProducts[i], r.product)
		require.Equal(t, "ARK-"+r.product, r.cert.Subject.CommonName)
		require.Equal(t, r.cert.Subject.String(), r.cert.Issuer.String(), "a root is self-issued")
		require.NoError(t, r.cert.CheckSignature(r.cert.SignatureAlgorithm, r.cert.RawTBSCertificate, r.cert.Signature), "a root is self-signed")
		require.Equal(t, AMDRootFingerprintSHA256[r.product], r.fingerprint, "%s: the embedded bytes must hash to the recorded fingerprint", r.product)
		require.Equal(t, r.product, pinnedAMDRootFor(r.cert))
	}
}

// TestVerifyAMDCertChains_KDSChains: the chains AMD KDS serves for each
// product line verify and are recognised as that product's, and a file holds
// them together: each is named, in the order of the file.
func TestVerifyAMDCertChains_KDSChains(t *testing.T) {
	t.Parallel()
	var all []byte
	var want []AMDChainInfo
	for _, p := range AMDProducts {
		of := AMDChainInfo{Product: p, Signer: AMDSignerVCEK, ASKSubjectCN: "SEV-" + p, ARKSubjectCN: "ARK-" + p, ARKFingerprintSHA256: AMDRootFingerprintSHA256[p]}
		infos, err := VerifyAMDCertChains(amdFixtureChain(t, p))
		require.NoError(t, err, p)
		require.Equal(t, []AMDChainInfo{of}, infos)
		all, want = append(all, amdFixtureChain(t, p)...), append(want, of)
	}
	infos, err := VerifyAMDCertChains(all)
	require.NoError(t, err)
	require.Equal(t, want, infos)
	infos, err = VerifyAMDCertChains(append(amdFixtureChain(t, "Genoa"), all...))
	require.NoError(t, err)
	require.Equal(t, []AMDChainInfo{want[1], want[0], want[2]}, infos, "a chain that is there twice counts once")
}

// TestAMDChainOf: a chip is held to the chain of its own product line, whatever
// else the file holds and in whatever order, and to none when its own is not
// there.
func TestAMDChainOf(t *testing.T) {
	t.Parallel()
	all := slices.Concat(amdFixtureChain(t, "Genoa"), amdFixtureChain(t, "Milan"), amdFixtureChain(t, "Turin"))
	mixed := certPEMs(t, all)
	slices.Reverse(mixed)
	for _, p := range AMDProducts {
		for name, file := range map[string][]byte{"alone": amdFixtureChain(t, p), "among others": all, "in another order": slices.Concat(mixed...)} {
			chain, err := amdChainOf(file, p)
			require.NoError(t, err, "%s, %s", p, name)
			require.Equal(t, certPEMs(t, amdFixtureChain(t, p)), certPEMs(t, chain), "%s, %s: as AMD serves it", p, name)
		}
	}
	_, err := amdChainOf(slices.Concat(amdFixtureChain(t, "Milan"), amdFixtureChain(t, "Turin")), "Genoa")
	require.ErrorContains(t, err, "the chip is of AMD's product line Genoa, and amd_cert_chain_path holds the chain of Milan and Turin")
	_, err = amdChainOf(nil, "Milan")
	require.ErrorContains(t, err, "no certificate")
}

// TestAMDRevoked_IsWhatAMDLists: the intermediates this build refuses are those
// of the lists AMD signs, no more and no less, and the document names them.
func TestAMDRevoked_IsWhatAMDLists(t *testing.T) {
	document, err := os.ReadFile("../../../docs/compliance/sev-snp-tcb-floors.md")
	require.NoError(t, err)
	require.Contains(t, string(document), "with or without a route to AMD. Read on "+amdRevokedReadOn+"\n")
	roots, err := pinnedAMDRoots()
	require.NoError(t, err)
	var listed []string
	for _, root := range roots {
		der, err := os.ReadFile(filepath.Join("testdata", "amd", "kds-"+root.product+"-crl.der"))
		require.NoError(t, err)
		list, err := x509.ParseRevocationList(der)
		require.NoError(t, err)
		require.NoError(t, list.CheckSignatureFrom(root.cert), "AMD's own list")
		for _, e := range list.RevokedCertificateEntries {
			listed = append(listed, fmt.Sprintf("| %s | %#x | %s |", root.product, e.SerialNumber, e.RevocationTime.Format(time.DateOnly)))
		}
	}
	var refused []string
	for _, r := range amdRevoked {
		refused = append(refused, fmt.Sprintf("| %s | %#x | %s |", r.Product, r.Serial, r.On))
		require.Contains(t, string(document), refused[len(refused)-1])
	}
	require.Equal(t, listed, refused)
}

// TestAMDChain_ARevokedIntermediateIsRefused: a chain AMD signed is refused once
// AMD has revoked its intermediate, wherever a chain is taken: at load, at
// construction, at verification. The one it revoked is not among our files, so
// the one it serves stands in its place.
func TestAMDChain_ARevokedIntermediateIsRefused(t *testing.T) {
	was := amdRevoked
	t.Cleanup(func() { amdRevoked = was })
	genoaLists := func(serial int64) {
		amdRevoked = slices.Clone(was)
		amdRevoked[0].Serial = serial
	}
	genoa, milan := amdFixtureChain(t, "Genoa"), amdFixtureChain(t, "Milan")
	genoaLists(0x020002)
	const refusal = "AMD revoked the intermediate \"SEV-Genoa\" of serial 0x20002 on 2022-10-31: `acpctl tee fetch-amd-chain` takes the one in its place"
	_, err := VerifyAMDCertChains(slices.Concat(milan, genoa))
	require.EqualError(t, err, refusal)
	_, err = NewGCPSEVVerifier(nil, Measurement{}, GCPSEVVerifierConfig{AMDRootPEM: genoa})
	require.ErrorContains(t, err, refusal)
	vcek, err := os.ReadFile(filepath.Join(azureCGPUCapture, "vcek.pem"))
	require.NoError(t, err)
	require.EqualError(t, realVerifyAMDChain(vcek, genoa), refusal)

	_, err = VerifyAMDCertChains(milan)
	require.NoError(t, err)
	genoaLists(0x010001) // the serial of Milan's intermediate
	_, err = VerifyAMDCertChains(milan)
	require.NoError(t, err, "a list is of one root's certificates")
}

// TestAMDChain_TheIntermediateIsOfTheRootsLine: one that a pinned root signed is
// refused all the same for another line than the root's, and under a name that is
// no intermediate's. AMD has issued none such, so a root of ours stands among the
// pinned ones.
func TestAMDChain_TheIntermediateIsOfTheRootsLine(t *testing.T) {
	roots, err := pinnedAMDRoots()
	require.NoError(t, err)
	t.Cleanup(func() { amdRoots = roots })
	key, der := selfSignedP384(t, "ARK-Milan", nil)
	ark, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	amdRoots = append(slices.Clone(roots), amdRoot{product: "Milan", cert: ark})
	for name, want := range map[string]string{
		"SEV-Milan":      "",
		"SEV-VLEK-Milan": "",
		"SEV-Genoa":      `the intermediate "SEV-Genoa" is not of the product line of the root "ARK-Milan"`,
		"SEV-VLEK-Genoa": `the intermediate "SEV-VLEK-Genoa" is not of the product line of the root "ARK-Milan"`,
		"Milan":          `the intermediate "Milan" is neither an ASK (SEV-<product>) nor an ASVK (SEV-VLEK-<product>)`,
	} {
		_, ask := issuedP384(t, name, der, key)
		_, err := VerifyAMDCertChains(certPEM(ask, der))
		if want == "" {
			require.NoError(t, err, name)
			continue
		}
		require.EqualError(t, err, want)
	}
}

// certPEMs is the certificates of a file, each as its own PEM.
func certPEMs(t *testing.T, file []byte) [][]byte {
	t.Helper()
	var certs [][]byte
	for rest := file; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return certs
		}
		certs = append(certs, pem.EncodeToMemory(b))
	}
}

// foreignAMDChain builds a chain shaped like AMD's — an RSA-PSS
// self-signed "ARK", an "ASK" it signs — under keys that are not AMD's,
// and a VCEK-shaped ECDSA P-384 leaf the fake ASK signs.
func foreignAMDChain(t *testing.T) (chainPEM, vcekDER []byte) {
	t.Helper()
	now := time.Now()
	arkKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	arkTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARK-Milan", Organization: []string{"Not AMD"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}
	arkDER, err := x509.CreateCertificate(rand.Reader, arkTmpl, arkTmpl, &arkKey.PublicKey, arkKey)
	require.NoError(t, err)
	ark, err := x509.ParseCertificate(arkDER)
	require.NoError(t, err)

	askKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	askTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "SEV-Milan", Organization: []string{"Not AMD"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}
	askDER, err := x509.CreateCertificate(rand.Reader, askTmpl, ark, &askKey.PublicKey, arkKey)
	require.NoError(t, err)
	ask, err := x509.ParseCertificate(askDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(3),
		Subject:            pkix.Name{CommonName: "SEV-VCEK", Organization: []string{"Not AMD"}},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	vcekDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, ask, &leafKey.PublicKey, askKey)
	require.NoError(t, err)

	chainPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...)
	return chainPEM, vcekDER
}

// TestAMDChain_ForeignRootRefused: a chain whose signatures all check but
// whose root is not AMD's is refused — at load (VerifyAMDCertChains), at
// verification (realVerifyAMDChain) and at construction of both verifiers —,
// and so is a file that holds one beside a genuine chain. Before ADR 0024 the
// first two accepted it.
func TestAMDChain_ForeignRootRefused(t *testing.T) {
	t.Parallel()
	chain, vcek := foreignAMDChain(t)

	for _, file := range [][]byte{chain, slices.Concat(amdFixtureChain(t, "Genoa"), chain), slices.Concat(chain, amdFixtureChain(t, "Genoa"))} {
		_, err := VerifyAMDCertChains(file)
		require.Error(t, err)
		require.Contains(t, err.Error(), "not an AMD root this build pins")

		_, err = NewGCPSEVVerifier(nil, Measurement{}, GCPSEVVerifierConfig{AMDRootPEM: file})
		require.Error(t, err)
		require.Contains(t, err.Error(), "not an AMD root this build pins")

		_, err = NewAzureCGPUVerifier(nil, Measurement{}, AzureCGPUVerifierConfig{AMDRootPEM: file})
		require.Error(t, err)
		require.Contains(t, err.Error(), "not an AMD root this build pins")
	}

	err := realVerifyAMDChain(vcek, chain)
	require.Error(t, err, "the leaf chains to the fake ASK and ARK, and must still be refused")
	require.Contains(t, err.Error(), "not an AMD root this build pins")

	// The genuine chains construct both verifiers.
	_, err = NewGCPSEVVerifier(nil, Measurement{}, GCPSEVVerifierConfig{AMDRootPEM: amdFixtureChain(t, "Milan")})
	require.NoError(t, err)
}

// TestVerifyAMDCertChains_Malformed: not a chain, half of one, an intermediate
// of another line or of another kind, two for one root — each refused with a
// reason, none accepted.
func TestVerifyAMDCertChains_Malformed(t *testing.T) {
	t.Parallel()
	milan, genoa := certPEMs(t, amdFixtureChain(t, "Milan")), certPEMs(t, amdFixtureChain(t, "Genoa"))
	vlek := certPEMs(t, awsCapture(t, "host-a", "kds/vlek-Milan-cert_chain.pem"))
	require.Len(t, milan, 2)
	require.Len(t, vlek, 2)
	for name, tc := range map[string]struct {
		file []byte
		want string
	}{
		"not PEM":                             {[]byte("not pem"), "no certificate"},
		"an intermediate alone":               {milan[0], `the intermediate "SEV-Milan" is there with no root (ARK) of its own`},
		"a root alone":                        {milan[1], `the root "ARK-Milan" is there with no intermediate`},
		"half of a second chain":              {slices.Concat(milan[0], milan[1], genoa[0]), `the intermediate "SEV-Genoa" is there with no root`},
		"the other half of it":                {slices.Concat(milan[0], milan[1], genoa[1]), `the root "ARK-Genoa" is there with no intermediate`},
		"an intermediate under another root":  {slices.Concat(genoa[0], milan[1]), "with no intermediate"},
		"two intermediates of one root":       {slices.Concat(milan[0], vlek[0], milan[1]), "a file holds one chain of a product line"},
		"chains for two kinds of leaf":        {slices.Concat(genoa[0], genoa[1], vlek[0], vlek[1]), `the intermediate "SEV-Genoa" vouches for VCEKs and "SEV-VLEK-Milan" for VLEKs`},
		"an intermediate that names the root": {slices.Concat(forgedASK(t, milan[1]), milan[1]), "ASK not signed by ARK"},
	} {
		_, err := VerifyAMDCertChains(tc.file)
		require.ErrorContains(t, err, tc.want, name)
	}
}

// forgedASK is an intermediate that names a root of AMD's as its issuer and is
// signed by somebody else.
func forgedASK(t *testing.T, arkPEM []byte) []byte {
	t.Helper()
	blk, _ := pem.Decode(arkPEM)
	ark, err := x509.ParseCertificate(blk.Bytes)
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	issuer := *ark
	issuer.PublicKey = &key.PublicKey
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "SEV-Milan"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}, &issuer, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestFetchAMDCertChain: fetched from a server that serves KDS's bytes,
// verified against the pinned roots; a chain of another product line, or
// an unknown product, is refused.
func TestFetchAMDCertChain(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	for _, p := range AMDProducts {
		p := p
		mux.HandleFunc("/vcek/v1/"+p+"/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(amdFixtureChain(t, p))
		})
	}
	// A server that answers the Milan path with the Genoa chain.
	mux.HandleFunc("/wrong/vcek/v1/Milan/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(amdFixtureChain(t, "Genoa"))
	})
	// And one that answers with two chains.
	mux.HandleFunc("/both/vcek/v1/Milan/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(slices.Concat(amdFixtureChain(t, "Milan"), amdFixtureChain(t, "Genoa")))
	})
	// One that has the providers' chains, whatever it is asked for, and one
	// whose root is not AMD's.
	mux.HandleFunc("/vlek/v1/Genoa/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(amdFixtureChain(t, "vlek-Genoa"))
	})
	mux.HandleFunc("/kind/vcek/v1/Genoa/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(amdFixtureChain(t, "vlek-Genoa"))
	})
	foreign, _ := foreignAMDChain(t)
	mux.HandleFunc("/foreign/vcek/v1/Genoa/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(foreign)
	})
	mux.HandleFunc("/trimmed/vcek/v1/Genoa/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.TrimSpace(amdFixtureChain(t, "Genoa")))
	})
	mux.HandleFunc("/trimmed/vcek/v1/Milan/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(amdFixtureChain(t, "Milan"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, p := range []string{"milan", "GENOA", "Turin"} {
		chain, info, err := FetchAMDCertChain(srv.URL, p)
		require.NoError(t, err, p)
		require.Equal(t, amdFixtureChain(t, info.Product), chain, "returned byte for byte as served")
		require.Equal(t, AMDRootFingerprintSHA256[info.Product], info.ARKFingerprintSHA256)
	}
	_, _, err := FetchAMDCertChain(srv.URL+"/wrong", "milan")
	require.Error(t, err)
	require.Contains(t, err.Error(), "returned a Genoa chain for Milan")
	_, _, err = FetchAMDCertChain(srv.URL+"/both", "milan")
	require.ErrorContains(t, err, "returned 2 chains for Milan")
	_, _, err = FetchAMDCertChain(srv.URL, "rome")
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown AMD product line")
	_, _, err = FetchAMDCertChain(srv.URL+"/missing", "milan")
	require.ErrorContains(t, err, "fetch Milan vcek chain: ")

	chain, info, err := FetchAMDCertChainSigned(srv.URL, "genoa", AMDSignerVLEK)
	require.NoError(t, err)
	require.Equal(t, amdFixtureChain(t, "vlek-Genoa"), chain)
	require.Equal(t, AMDSignerVLEK, info.Signer)
	_, _, err = FetchAMDCertChain(srv.URL+"/kind", "genoa")
	require.ErrorContains(t, err, "the server returned a vlek chain (SEV-VLEK-Genoa) for vcek")
	_, _, err = FetchAMDCertChain(srv.URL+"/foreign", "genoa")
	require.ErrorContains(t, err, "the Genoa chain served does not verify: ")

	// Several lines are one file, each once, in the order asked for, and each
	// certificate begins on a line of its own.
	for _, at := range []string{"", "/trimmed"} {
		file, infos, err := FetchAMDCertChains(srv.URL+at, "genoa, Genoa,milan", AMDSignerVCEK)
		require.NoError(t, err)
		require.Equal(t, string(bytes.TrimSpace(amdFixtureChain(t, "Genoa")))+"\n"+string(amdFixtureChain(t, "Milan")), string(file))
		require.Len(t, infos, 2)
		require.Equal(t, []string{"Genoa", "Milan"}, []string{infos[0].Product, infos[1].Product})
	}
	file, infos, err := FetchAMDCertChains(srv.URL, "milan,rome", AMDSignerVCEK)
	require.ErrorContains(t, err, "unknown AMD product line")
	require.Empty(t, file)
	require.Empty(t, infos)
}
