// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
	"strings"
	"testing"
)

// TestParseProvider_Valid checks that the name of every family is read, in
// upper or lower case and with spaces around it.
func TestParseProvider_Valid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		input string
		want  Provider
	}{
		{"simulated", ProviderSimulated},
		{"SIMULATED", ProviderSimulated},
		{" simulated ", ProviderSimulated},
		{"aws-nitro", ProviderAWSNitro},
		{"AWS-NITRO", ProviderAWSNitro},
		{"gcp-sev-snp", ProviderGCPSEVSNP},
		{"gcp-tdx", ProviderGCPTDX},
		{"azure-cgpu", ProviderAzureCGPU},
		{"azure-sev-snp", ProviderAzureSEVSNP},
		{"gcp-sev-snp-vtpm", ProviderGCPSEVSNPVTPM},
		{"aws-sev-snp", ProviderAWSSEVSNP},
	}
	for _, c := range cases {
		got, err := ParseProvider(c.input)
		if err != nil {
			t.Errorf("ParseProvider(%q): unexpected error %v", c.input, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseProvider(%q): got %q, want %q", c.input, got, c.want)
		}
	}
}

// TestParseProvider_Invalid checks what is refused, and that the answer names
// what was asked for and lists what this build has.
func TestParseProvider_Invalid(t *testing.T) {
	t.Parallel()
	const has = `(valid: [simulated aws-nitro gcp-sev-snp gcp-tdx azure-cgpu azure-sev-snp gcp-sev-snp-vtpm aws-sev-snp]; also [nitro sev-snp tdx] and "auto")`
	cases := []string{
		"",
		"unknown",
		"aws_nitro",   // wrong separator
		"gcp sev snp", // wrong separator
		// Families this build does not have.
		"sgx",
		"sgx-dcap",
		"azure-sgx",
		"intel-sgx-dcap",
		"intel sgx dcap",
	}
	for _, c := range cases {
		_, err := ParseProvider(c)
		if want := fmt.Sprintf("tee: unknown provider %q %s", c, has); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseProvider(%q): %v, want %s", c, err, want)
		}
	}
}

// TestAllProviders_StableOrder pins the families of this build and their
// order.
func TestAllProviders_StableOrder(t *testing.T) {
	t.Parallel()
	got := AllProviders()
	want := []Provider{
		ProviderSimulated,
		ProviderAWSNitro,
		ProviderGCPSEVSNP,
		ProviderGCPTDX,
		ProviderAzureCGPU,
		ProviderAzureSEVSNP,
		ProviderGCPSEVSNPVTPM,
		ProviderAWSSEVSNP,
	}
	if len(got) != len(want) {
		t.Fatalf("AllProviders length = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("AllProviders[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
