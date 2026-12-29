// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// Provider names a family of TEE, as configurations and records spell it.
//
// A new family takes a Producer and a Verifier in files of its own, and:
//
//  1. a constant here and a place in AllProviders;
//  2. a case in BuildVerifier, and in the buildTEEProducer of each program
//     that runs on it;
//  3. the media type of its Evidence, in EvidenceMediaType;
//  4. its sealer, in SealerKindForProvider and SealsToOneMachine;
//  5. the contract of contract_test.go, run against it.
type Provider string

const (
	// ProviderSimulated is a TEE in software (Ed25519 and AES-GCM), for
	// development and tests. See simulated.go.
	ProviderSimulated Provider = "simulated"

	// ProviderAWSNitro is an AWS Nitro enclave. Its Nitro Secure Module
	// (NSM, /dev/nsm) returns attestation documents, COSE_Sign1 in CBOR,
	// signed under a certificate that chains to AWS's root. See
	// aws_nitro.go.
	ProviderAWSNitro Provider = "aws-nitro"

	// ProviderGCPSEVSNP is a GCP Confidential VM on AMD SEV-SNP. Its reports
	// come through configfs-tsm, signed by the chip's VCEK. See
	// gcp_sev_snp.go.
	ProviderGCPSEVSNP Provider = "gcp-sev-snp"

	// ProviderGCPTDX is the GCP Confidential VMs backend on Intel TDX (c3,
	// and a3 with an H100 in confidential mode). Quotes come through
	// configfs-tsm and chain to the Intel SGX Root CA; the platform's TCB
	// is evaluated against Intel PCS. See gcp_tdx.go.
	ProviderGCPTDX Provider = "gcp-tdx"

	// ProviderAzureCGPU is the Azure Confidential VM with NVIDIA H100
	// backend (NCC H100 v5): the SEV-SNP report from the vTPM's HCL report
	// bound to a caller's nonce through a TPM quote by the attestation key
	// the chip named, and NVIDIA's signed attestation tokens for the GPU.
	// See azure_cgpu.go.
	ProviderAzureCGPU Provider = "azure-cgpu"

	// ProviderAzureSEVSNP is the Azure Confidential VM on AMD SEV-SNP
	// without a GPU (DCasv5, ECasv5 and their kin): the SEV-SNP report from
	// the vTPM's HCL report bound to a caller's nonce through a TPM quote by
	// the attestation key the chip named — azure-cgpu without the GPU half.
	// See azure_sev_snp.go.
	ProviderAzureSEVSNP Provider = "azure-sev-snp"

	// ProviderGCPSEVSNPVTPM is the GCP Confidential VM on AMD SEV-SNP that
	// attests with its chip and its vTPM under one challenge: the chip's
	// report naming the vTPM's attestation key, and that key's quote over
	// the boot PCRs, the key certified by Google's EK/AK CA. The launch
	// measurement there is Google's firmware; the vTPM carries the kernel.
	// See gcp_sev_snp_vtpm.go and ADR 0037.
	ProviderGCPSEVSNPVTPM Provider = "gcp-sev-snp-vtpm"

	// ProviderAWSSEVSNP is an EC2 instance on AMD SEV-SNP (m6a, c6a, r6a
	// with AmdSevSnp enabled): the report signed by the VLEK AMD issues to
	// the cloud provider, not by the chip's VCEK, and carried with the
	// VLEK the host shows beside it; no chip identity, a provider identity
	// instead. See aws_sev_snp.go and ADR 0038.
	ProviderAWSSEVSNP Provider = "aws-sev-snp"
)

// AllProviders returns every Provider of this build, in stable order.
func AllProviders() []Provider {
	return []Provider{
		ProviderSimulated,
		ProviderAWSNitro,
		ProviderGCPSEVSNP,
		ProviderGCPTDX,
		ProviderAzureCGPU,
		ProviderAzureSEVSNP,
		ProviderGCPSEVSNPVTPM,
		ProviderAWSSEVSNP,
	}
}

// QuotesTheBoot reports whether a family's evidence carries its boot in a
// vTPM quote — the families whose launch measurement is the cloud's and
// whose OS only the vTPM measures (ADR 0037): the PCR selection quoted is
// the operator's (tee.vtpm_quote_pcrs), and a peer pins the digest over it.
func QuotesTheBoot(p Provider) bool {
	return p == ProviderGCPSEVSNPVTPM || p == ProviderAzureSEVSNP || p == ProviderAzureCGPU
}

// ParseProvider reads the name of a Provider in upper or lower case, with
// spaces around it or without. It also takes the short names of ADR 0025 and
// "auto". Any other name is refused, and the refusal lists the names it takes.
func ParseProvider(s string) (Provider, error) {
	norm := Provider(strings.ToLower(strings.TrimSpace(s)))
	for _, p := range AllProviders() {
		if p == norm {
			return p, nil
		}
	}
	// The short names of ADR 0025, and "auto" (provider_auto.go).
	if canonical, ok := providerAliases[norm]; ok {
		return canonical, nil
	}
	if norm == ProviderAuto {
		return ProviderAuto, nil
	}
	return "", shared_errors.Structural(
		shared_errors.CodeFieldValueInvalid,
		fmt.Sprintf("tee: unknown provider %q (valid: %v; also %v and %q)", s, AllProviders(), ProviderAliases(), ProviderAuto),
		nil,
	)
}

// VerifierSpec is what BuildVerifier makes a Verifier from.
type VerifierSpec struct {
	Provider Provider

	// AttestorPubKey is the Ed25519 key a simulated TEE signs with. The
	// families in hardware do not read it: their Evidence leads to a
	// vendor's root.
	AttestorPubKey crypto.PublicKey

	// ExpectedMeasurement is the measurement the producer must attest to.
	// Any other is refused with an Integrity error.
	ExpectedMeasurement Measurement

	AWSNitro    AWSNitroVerifierConfig
	GCPSEV      GCPSEVVerifierConfig
	GCPTDX      GCPTDXVerifierConfig
	AzureCGPU   AzureCGPUVerifierConfig
	AzureSEVSNP AzureSEVSNPVerifierConfig
	GCPSEVVTPM  GCPSEVVTPMVerifierConfig
	AWSSEVSNP   AWSSEVSNPVerifierConfig
}

// BuildVerifier makes the Verifier of spec.Provider. A verifier needs no TEE
// of its own, so any host can make one.
func BuildVerifier(spec VerifierSpec) (Verifier, error) {
	switch spec.Provider {
	case ProviderSimulated:
		return NewSimulatedVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement), nil
	case ProviderAWSNitro:
		return NewAWSNitroVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement, spec.AWSNitro)
	case ProviderGCPSEVSNP:
		return NewGCPSEVVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement, spec.GCPSEV)
	case ProviderGCPTDX:
		return NewGCPTDXVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement, spec.GCPTDX)
	case ProviderAzureCGPU:
		return NewAzureCGPUVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement, spec.AzureCGPU)
	case ProviderAzureSEVSNP:
		return NewAzureSEVSNPVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement, spec.AzureSEVSNP)
	case ProviderGCPSEVSNPVTPM:
		return NewGCPSEVVTPMVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement, spec.GCPSEVVTPM)
	case ProviderAWSSEVSNP:
		return NewAWSSEVSNPVerifier(spec.AttestorPubKey, spec.ExpectedMeasurement, spec.AWSSEVSNP)
	default:
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("tee: BuildVerifier: unknown provider %q", spec.Provider),
			nil,
		)
	}
}
