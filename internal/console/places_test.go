// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A place is shown by the name its cloud has for it, however the operator
// wrote it; and where the console knows no name for it, as it was written.
func TestStandsAt(t *testing.T) {
	for place, want := range map[string]Stands{
		"gcp-europe-west4":      {"Google Cloud", "Netherlands"},
		"gcp-europe-west4-b":    {"Google Cloud", "Netherlands"},
		"google:europe-west12":  {"Google Cloud", "Turin"},
		"europe-west1":          {"Google Cloud", "Belgium"},
		"aws-us-east-2":         {"AWS", "Ohio"},
		"amazon/us-east-2a":     {"AWS", "Ohio"},
		"eu-west-1":             {"AWS", "Ireland"},
		"azure-westeurope":      {"Azure", "Netherlands"},
		"microsoft.westus2-1":   {"Azure", "Washington State"},
		"eastus2":               {"Azure", "Virginia"},
		"gcp-europe-west99":     {"Google Cloud", "europe-west99"},
		"aws-us-east-1-bos-1a":  {"AWS", "us-east-1-bos-1a"},
		"gcp-us-east-2":         {"Google Cloud", "us-east-2"},
		"awsome-site":           {"", "awsome-site"},
		"gcp":                   {"", "gcp"},
		"aws-":                  {"", "aws-"},
		"head-office/room-2":    {"", "head-office/room-2"},
		"cloud-1":               {"", "cloud-1"},
		"europe-west4-backup-b": {"", "europe-west4-backup-b"},
	} {
		require.Equal(t, want, standsAt(place), place)
	}
}

// No two clouds have a region of one name: a region alone says whose it is.
func TestClouds_ARegionIsOfOneCloud(t *testing.T) {
	whose := map[string]string{}
	for _, c := range clouds {
		require.NotEmpty(t, c.regions, c.name)
		for region, place := range c.regions {
			require.NotEmpty(t, place, region)
			require.Empty(t, whose[region], "%s is of %s, and of %s too", region, c.name, whose[region])
			whose[region] = c.name
		}
	}
}
