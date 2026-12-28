// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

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
		if got := r.byRole(errors.New(tc.said)); got != tc.want {
			t.Fatalf("%q under %s and %s: %q, want %q", tc.said, tc.bundles, tc.restores, got, tc.want)
		}
	}
}

// Where the gate's program is, and what it was told to load, is for this
// destination's own log: what it signs of a gate that could not run, which goes
// to every custodian, says why, and names no such place.
func TestRestorer_WhereTheGatesProgramIsIsForItsOwnLog(t *testing.T) {
	program := `cat > /dev/null; echo "no '$BASE/config.json' for $1/adapter.bin, says $LIB/door.py of $2/more: /usr/lib/python3/json.py" >&2; exit 1`
	f, kid := restoreWith(t, &GateConfig{Command: []string{"/bin/sh", "-c", program, "sh", GenomePlaceholder, "/opt/its tools"},
		Env: []string{"BASE=/srv/models/base", "LIB=/opt/its lib"}, Required: true}, modelGenome(t))
	require.Contains(t, f.logs.String(), "no '/srv/models/base/config.json' for "+f.restores+"/"+kid+"/adapter.bin, says /opt/its lib/door.py of /opt/its tools/more: /usr/lib/python3/json.py")
	said := f.saidFailed(kid)
	require.Contains(t, said, `batched backend "sh" failed: no 'config.json' for the restore directory/`+kid+`/adapter.bin, says door.py of more: json.py: exit status 1`)
	for _, where := range []string{"/srv", "/opt", "/usr", "/bin", f.restores} {
		require.NotContains(t, said, where)
	}
}
