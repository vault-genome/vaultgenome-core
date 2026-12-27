// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"regexp"
	"strings"
)

// Stands is where a machine stands, in a person's words: Google Cloud,
// Netherlands. A policy names the place as programs do (gcp-europe-west4);
// one the console does not know by name is shown as the operator wrote it,
// under no cloud.
type Stands struct {
	Cloud string `json:"cloud,omitempty"`
	Place string `json:"place"`
}

// cloud is a cloud whose regions the console knows by name.
type cloud struct {
	name string
	// said are the words a policy's place may begin with to name the cloud,
	// and zone is what one of its zones adds to the name of its region.
	said    []string
	zone    *regexp.Regexp
	regions map[string]string
}

// standsAt says where the place a policy names is. No two clouds have a
// region of one name, so that a place is known by its region alone; one that
// begins with a cloud's name is that cloud's, whether or not the console
// knows the region.
func standsAt(place string) Stands {
	for _, c := range clouds {
		region, named := place, false
		for _, said := range c.said {
			if rest, begins := strings.CutPrefix(place, said); begins && len(rest) > 1 && strings.Contains("-_.:/", rest[:1]) {
				region, named = rest[1:], true
			}
		}
		where, known := c.regions[region]
		if !known {
			where, known = c.regions[c.zone.ReplaceAllString(region, "")]
		}
		if known {
			return Stands{Cloud: c.name, Place: where}
		}
		if named {
			return Stands{Cloud: c.name, Place: region}
		}
	}
	return Stands{Place: place}
}

// clouds are the regions of the three clouds as their own lists had them on
// 24 December 2026, each by the shortest name its list's words for the
// location give:
//
//	https://cloud.google.com/compute/docs/regions-zones
//	https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html
//	https://learn.microsoft.com/en-us/azure/reliability/regions-list
var clouds = []cloud{
	{name: "Google Cloud", said: []string{"gcp", "google"}, zone: regexp.MustCompile(`-[a-z]$`), regions: map[string]string{
		"africa-south1":           "Johannesburg",
		"asia-east1":              "Taiwan",
		"asia-east2":              "Hong Kong",
		"asia-northeast1":         "Tokyo",
		"asia-northeast2":         "Osaka",
		"asia-northeast3":         "Seoul",
		"asia-south1":             "Mumbai",
		"asia-south2":             "Delhi",
		"asia-southeast1":         "Singapore",
		"asia-southeast2":         "Jakarta",
		"asia-southeast3":         "Bangkok",
		"australia-southeast1":    "Sydney",
		"australia-southeast2":    "Melbourne",
		"europe-central2":         "Warsaw",
		"europe-north1":           "Finland",
		"europe-north2":           "Stockholm",
		"europe-southwest1":       "Madrid",
		"europe-west1":            "Belgium",
		"europe-west2":            "London",
		"europe-west3":            "Frankfurt",
		"europe-west4":            "Netherlands",
		"europe-west6":            "Zurich",
		"europe-west8":            "Milan",
		"europe-west9":            "Paris",
		"europe-west10":           "Berlin",
		"europe-west12":           "Turin",
		"me-central1":             "Doha",
		"me-central2":             "Dammam",
		"me-west1":                "Tel Aviv",
		"northamerica-northeast1": "Montréal",
		"northamerica-northeast2": "Toronto",
		"northamerica-south1":     "Querétaro",
		"southamerica-east1":      "São Paulo",
		"southamerica-west1":      "Santiago",
		"us-central1":             "Iowa",
		"us-east1":                "South Carolina",
		"us-east4":                "Virginia",
		"us-east5":                "Columbus",
		"us-south1":               "Dallas",
		"us-west1":                "Oregon",
		"us-west2":                "Los Angeles",
		"us-west3":                "Salt Lake City",
		"us-west4":                "Las Vegas",
	}},
	{name: "AWS", said: []string{"aws", "amazon"}, zone: regexp.MustCompile(`[a-z]$`), regions: map[string]string{
		"af-south-1":     "Cape Town",
		"ap-east-1":      "Hong Kong",
		"ap-east-2":      "Taipei",
		"ap-northeast-1": "Tokyo",
		"ap-northeast-2": "Seoul",
		"ap-northeast-3": "Osaka",
		"ap-south-1":     "Mumbai",
		"ap-south-2":     "Hyderabad",
		"ap-southeast-1": "Singapore",
		"ap-southeast-2": "Sydney",
		"ap-southeast-3": "Jakarta",
		"ap-southeast-4": "Melbourne",
		"ap-southeast-5": "Malaysia",
		"ap-southeast-6": "New Zealand",
		"ap-southeast-7": "Thailand",
		"ca-central-1":   "Canada",
		"ca-west-1":      "Calgary",
		"eu-central-1":   "Frankfurt",
		"eu-central-2":   "Zurich",
		"eu-north-1":     "Stockholm",
		"eu-south-1":     "Milan",
		"eu-south-2":     "Spain",
		"eu-west-1":      "Ireland",
		"eu-west-2":      "London",
		"eu-west-3":      "Paris",
		"il-central-1":   "Tel Aviv",
		"me-central-1":   "UAE",
		"me-south-1":     "Bahrain",
		"mx-central-1":   "Mexico",
		"sa-east-1":      "São Paulo",
		"us-east-1":      "Virginia",
		"us-east-2":      "Ohio",
		"us-west-1":      "California",
		"us-west-2":      "Oregon",
	}},
	{name: "Azure", said: []string{"azure", "microsoft"}, zone: regexp.MustCompile(`-[0-9]$`), regions: map[string]string{
		"australiacentral":   "Canberra",
		"australiacentral2":  "Canberra",
		"australiaeast":      "New South Wales",
		"australiasoutheast": "Victoria",
		"austriaeast":        "Vienna",
		"belgiumcentral":     "Brussels",
		"brazilsouth":        "São Paulo",
		"brazilsoutheast":    "Rio",
		"canadacentral":      "Toronto",
		"canadaeast":         "Quebec",
		"centralindia":       "Pune",
		"centralus":          "Iowa",
		"chilecentral":       "Santiago",
		"denmarkeast":        "Copenhagen",
		"eastasia":           "Hong Kong",
		"eastus":             "Virginia",
		"eastus2":            "Virginia",
		"francecentral":      "Paris",
		"francesouth":        "Marseille",
		"germanynorth":       "Berlin",
		"germanywestcentral": "Frankfurt",
		"indiasouthcentral":  "Hyderabad",
		"indonesiacentral":   "Jakarta",
		"israelcentral":      "Israel",
		"italynorth":         "Milan",
		"japaneast":          "Tokyo",
		"japanwest":          "Osaka",
		"koreacentral":       "Seoul",
		"koreasouth":         "Busan",
		"malaysiawest":       "Kuala Lumpur",
		"mexicocentral":      "Querétaro",
		"newzealandnorth":    "Auckland",
		"northcentralus":     "Illinois",
		"northeurope":        "Ireland",
		"norwayeast":         "Norway",
		"norwaywest":         "Norway",
		"polandcentral":      "Warsaw",
		"qatarcentral":       "Doha",
		"saudiarabiaeast":    "Dammam",
		"southafricanorth":   "Johannesburg",
		"southafricawest":    "Cape Town",
		"southcentralus":     "Texas",
		"southeastasia":      "Singapore",
		"southeastasia3":     "Senai",
		"southindia":         "Chennai",
		"spaincentral":       "Madrid",
		"swedencentral":      "Gävle",
		"switzerlandnorth":   "Zurich",
		"switzerlandwest":    "Geneva",
		"taiwannorth":        "Taipei",
		"uaecentral":         "Abu Dhabi",
		"uaenorth":           "Dubai",
		"uksouth":            "London",
		"ukwest":             "Cardiff",
		"westcentralus":      "Wyoming",
		"westeurope":         "Netherlands",
		"westindia":          "Mumbai",
		"westus":             "California",
		"westus2":            "Washington State",
		"westus3":            "Phoenix",
	}},
}
