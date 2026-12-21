// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// The chip a producer's machine names is read from the report the producer
// took when it was opened — CHIP_ID, 64 bytes at 0x1A0 of the report, by
// AMD's ABI — in the lower-case hex the records print. A report signed by
// a VLEK names none, and a producer of a family without a chip has none.
func TestChipOf_IsTheChipTheMachinesReportsName(t *testing.T) {
	raw := awsCapture(t, "host-a", "configfs/report1.bin")
	require.Equal(t, make([]byte, 64), raw[0x1A0:0x1E0], "the captured EC2 report names no chip")
	ec2, err := newGCPSEVProducer(GCPSEVProducerConfig{}, &awsHostTSM{raw: raw})
	require.NoError(t, err)
	_, ok := ChipOf(ec2)
	require.False(t, ok, "a report under a VLEK names no chip")

	named := append([]byte(nil), raw...)
	for i := range 64 {
		named[0x1A0+i] = byte(0xC0 + i)
	}
	want := hex.EncodeToString(named[0x1A0:0x1E0])
	chip, err := newGCPSEVProducer(GCPSEVProducerConfig{}, &awsHostTSM{raw: named})
	require.NoError(t, err)
	got, ok := ChipOf(chip)
	require.True(t, ok)
	require.Equal(t, want, got)
	got, ok = ChipOf(&GCPSEVVTPMProducer{chip: chip})
	require.True(t, ok, "a vTPM guest names its chip's")
	require.Equal(t, want, got)

	snp := &sevSNPReport{}
	copy(snp.ChipID[:], named[0x1A0:0x1E0])
	for _, p := range []Producer{&AzureSEVSNPProducer{vtpm: &azureVTPM{hcl: &hclReport{SNP: snp}}}, &AzureCGPUProducer{vtpm: &azureVTPM{hcl: &hclReport{SNP: snp}}}} {
		got, ok = ChipOf(p)
		require.True(t, ok, "%T names the chip of the SNP report in its HCL report", p)
		require.Equal(t, want, got)
	}

	sim, err := NewSimulated([]byte("chipless"), bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	_, ok = ChipOf(sim)
	require.False(t, ok, "a simulated TEE names no chip")
}
