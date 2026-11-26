// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import "testing"

// What the destination says on the wire names its directories by what
// they are, the one inside the other too (finding A8-6).
func TestByRole_NamesTheDirectoriesByWhatTheyAre(t *testing.T) {
	for _, tc := range []struct{ bundles, restores, said, want string }{
		{"/srv/acp/bundles", "/srv/acp/restores", "open /srv/acp/bundles/x.genome: no such file or directory", "open the bundle directory/x.genome: no such file or directory"},
		{"/data", "/data/restores", "mkdir /data/restores/k1: permission denied", "mkdir the restore directory/k1: permission denied"},
		{"/data/bundles", "/data", "open /data/bundles/x.genome: denied; remove /data/k1: busy", "open the bundle directory/x.genome: denied; remove the restore directory/k1: busy"},
		{"/srv/acp/bundles/", "/srv/acp/restores", "rename /srv/acp/bundles/.upload-1: busy", "rename the bundle directory/.upload-1: busy"},
	} {
		r := &Restorer{cfg: Config{BundleDir: tc.bundles, RestoreDir: tc.restores}}
		if got := r.byRole(tc.said); got != tc.want {
			t.Fatalf("%q under %s and %s: %q, want %q", tc.said, tc.bundles, tc.restores, got, tc.want)
		}
	}
}
