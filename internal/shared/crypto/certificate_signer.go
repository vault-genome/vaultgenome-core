// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crypto

import (
	stdcrypto "crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// CertificateSigner issues X.509 certificates (crypto/x509.CreateCertificate)
// under a signing key that is held elsewhere: public is its public half, and
// sign signs a whole message under it, as SigningKey.Sign does. Every suite is
// an algorithm of X.509 too.
func CertificateSigner(public SuitePublicKey, sign func(msg []byte) ([]byte, error)) (stdcrypto.MessageSigner, error) {
	if sign == nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "crypto: no key to issue a certificate under", nil)
	}
	std, err := public.Standard()
	if err != nil {
		return nil, err
	}
	return certificateSigner{suite: public.Suite, public: std, sign: sign}, nil
}

// Standard is the key as the standard library has it: an ed25519.PublicKey,
// an *ecdsa.PublicKey or an *mldsa.PublicKey.
func (k SuitePublicKey) Standard() (stdcrypto.PublicKey, error) {
	der, err := PublicKeyPKIX(k.Suite, k.Bytes)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}

type certificateSigner struct {
	suite  SignatureSuite
	public stdcrypto.PublicKey
	sign   func(msg []byte) ([]byte, error)
}

func (s certificateSigner) Public() stdcrypto.PublicKey { return s.public }

// Sign implements crypto.Signer, which hands over a digest. A key of ours
// signs messages.
func (s certificateSigner) Sign(io.Reader, []byte, stdcrypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("crypto: this key signs a message whole, and no digest of one")
}

// SignMessage implements crypto.MessageSigner. A certificate carries an ECDSA
// signature as the two numbers in ASN.1, and any other as it is.
func (s certificateSigner) SignMessage(_ io.Reader, msg []byte, _ stdcrypto.SignerOpts) ([]byte, error) {
	sig, err := s.sign(msg)
	if err != nil || s.suite != SuiteECDSAP384SHA384 {
		return sig, err
	}
	if len(sig) != ecdsaP384SignatureLen {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "crypto: "+string(s.suite)+" signature length wrong", nil)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig[:ecdsaP384ScalarSize]), new(big.Int).SetBytes(sig[ecdsaP384ScalarSize:])})
}
