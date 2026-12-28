// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// --- construction --------------------------------------------------------

// A directory that cannot be created stops New: the daemon must not come up
// unable to find bundles or serve receipts.
func TestNew_RefusesDirectoriesItCannotUse(t *testing.T) {
	dest, err := tee.NewSimulated([]byte("w"), []byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	store := keys.NewInMemoryStore(shared_time.NewSystemClock())
	root := t.TempDir()
	file := filepath.Join(root, "a-file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o644))

	cases := []struct{ name, bundle, restore, wantSubstr string }{
		{"bundle dir under a regular file", filepath.Join(file, "bundles"), filepath.Join(root, "restores"), "not a directory"},
		{"restore dir under a regular file", filepath.Join(root, "bundles"), filepath.Join(file, "restores"), "not a directory"},
	}
	if os.Geteuid() != 0 { // root lists every directory
		closed := filepath.Join(root, "closed")
		require.NoError(t, os.Mkdir(closed, 0o300))
		t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
		cases = append(cases, struct{ name, bundle, restore, wantSubstr string }{"restore dir that does not list", filepath.Join(root, "bundles"), closed, "open " + closed + ": permission denied"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(Config{BundleDir: tc.bundle, RestoreDir: tc.restore, Keys: store, TEE: dest, Kind: tee.ProviderSimulated})
			require.Nil(t, r)
			require.Error(t, err)
			require.Contains(t, err.Error(), "restorer: ")
			require.Contains(t, err.Error(), tc.wantSubstr)
		})
	}
}

// A daemon stopped between writing a tree and signing for it leaves the
// tree without a receipt. The next start removes it. A tree that was
// signed for stays, and so does what is not named as a genome key.
func TestNew_RemovesTheTreeNoReceiptStandsBeside(t *testing.T) {
	f := newFixture(t)
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome"), blob, 0o644))
	f.release(kid, dek, "signed")
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State)

	_, _, cut := f.seal(map[string]string{"adapter/adapter_model.safetensors": "another genome"})
	writeTree(t, filepath.Join(f.restores, cut), map[string]string{"adapter/adapter_model.safetensors": "another genome"})
	writeTree(t, filepath.Join(f.restores, "notes"), map[string]string{"readme.txt": "not a genome"})
	require.NoError(t, os.WriteFile(filepath.Join(f.restores, "a-file"), []byte("x"), 0o644))

	f.r = f.open()
	require.NoDirExists(t, filepath.Join(f.restores, cut), "the tree of the restore that did not end")
	require.Equal(t, adapter, readTree(t, filepath.Join(f.restores, kid)), "the tree that was signed for")
	require.FileExists(t, filepath.Join(f.restores, kid+receiptSuffix))
	require.FileExists(t, filepath.Join(f.restores, "notes", "readme.txt"))
	require.FileExists(t, filepath.Join(f.restores, "a-file"))
	require.Len(t, f.r.Records(), 1)
	require.Equal(t, StateRestored, f.record(kid).State)
}

// A tree without a receipt that cannot be removed stops New: the daemon
// does not come up beside a genome nobody signed for.
func TestNew_RefusesToStartBesideATreeItCannotRemove(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root removes entries of a directory regardless of its mode")
	}
	f := newFixture(t)
	_, _, cut := f.seal(adapter)
	writeTree(t, filepath.Join(f.restores, cut), adapter)
	require.NoError(t, os.Chmod(f.restores, 0o555))
	t.Cleanup(func() { _ = os.Chmod(f.restores, 0o755) })

	r, err := New(Config{BundleDir: f.bundles, RestoreDir: f.restores, Keys: f.keys, TEE: f.tee, Kind: tee.ProviderSimulated,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.Nil(t, r)
	require.ErrorContains(t, err, "restorer: a tree without a receipt could not be removed")
	var kept *KeptError
	require.ErrorAs(t, err, &kept, "what is in the way was kept here, and is none of the configuration")
	require.ErrorIs(t, err, fs.ErrPermission)
	_, err = New(Config{BundleDir: f.bundles, RestoreDir: f.restores})
	require.Error(t, err)
	require.False(t, errors.As(err, &kept), "%v", err)
}

// What restores cut short left in a directory that none restores into any more
// goes as what they left in a restorer's own: each that can, and that one cannot
// is told. What a receipt stands beside stays, whether it reads or not.
func TestSweep(t *testing.T) {
	const cut, other, signed = "genome-0123456789ab-g1-0123456789ab", "genome-0123456789ab-g2-0123456789ab", "genome-0123456789ab-g3-0123456789ab"
	const file = "genome-0123456789ab-g4-0123456789ab" // no tree, whoever put it there
	var log bytes.Buffer
	to := slog.New(slog.NewTextHandler(&log, nil))
	dir := t.TempDir()
	for _, tree := range []string{cut, other, signed, "notes"} {
		writeTree(t, filepath.Join(dir, tree), adapter)
	}
	for _, name := range []string{cut + endsSuffix, signed + endsSuffix, signed + receiptSuffix, other + closedReceiptSuffix, other + closedSuffix, file} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("{"), 0o600))
	}
	require.NoError(t, Sweep(filepath.Join(dir, "absent"), to))
	require.ErrorContains(t, Sweep(filepath.Join(dir, signed+receiptSuffix), to), "not a directory")
	if os.Geteuid() != 0 { // root removes entries of a directory regardless of its mode
		shut := filepath.Join(dir, cut)
		require.NoError(t, os.Chmod(shut, 0o500))
		err := Sweep(dir, to)
		require.ErrorIs(t, err, fs.ErrPermission)
		require.ErrorContains(t, err, "restorer: a tree without a receipt could not be removed: ")
		require.DirExists(t, shut)
		require.NoError(t, os.Chmod(shut, 0o700))

		ends := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(ends, cut+endsSuffix), []byte("{}"), 0o600))
		require.NoError(t, os.Chmod(ends, 0o500))
		err = Sweep(ends, to)
		require.ErrorIs(t, err, fs.ErrPermission)
		require.ErrorContains(t, err, "restorer: the end of a decision kept beside no receipt could not be removed: ")
		require.NoError(t, os.Chmod(ends, 0o700))
		require.NoError(t, Sweep(ends, to))
		require.NoFileExists(t, filepath.Join(ends, cut+endsSuffix))
	} else {
		require.NoError(t, Sweep(dir, to))
	}
	require.NoDirExists(t, filepath.Join(dir, other), "one that stays keeps no other")
	require.NoError(t, Sweep(dir, to))
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	require.ElementsMatch(t, []string{signed, signed + endsSuffix, signed + receiptSuffix, other + closedReceiptSuffix, other + closedSuffix, file, "notes"}, names)
	for _, kid := range []string{cut, other} {
		require.Equal(t, 1, strings.Count(log.String(), `msg="genome tree without a receipt removed" key_id=`+kid+` why="its restore did not end"`), log.String())
	}
	require.NotContains(t, log.String(), signed)
}

// --- the work loop --------------------------------------------------------

// With no key waiting, work does not even look at the bundle directory.
func TestWork_DoesNothingWhenNoKeyIsWaiting(t *testing.T) {
	f := newFixture(t)
	blob, _, _ := f.seal(adapter)
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome"), blob, 0o644))
	f.r.work(context.Background())
	require.Empty(t, f.r.Records())
	require.Empty(t, f.r.index, "no scan without a waiting key")
}

// A context that is already over stops work before any restore starts,
// so a daemon shutting down does not begin a restore it cannot finish.
func TestWork_StopsWhenTheContextIsOver(t *testing.T) {
	f := newFixture(t)
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome"), blob, 0o644))
	f.release(kid, dek, "shutdown")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.r.work(ctx)
	require.Equal(t, StateWaiting, f.record(kid).State)
	require.Contains(t, f.r.index, filepath.Join(f.bundles, "g.genome"), "the scan ran; the restore did not")
	_, err := os.Stat(filepath.Join(f.restores, kid))
	require.True(t, os.IsNotExist(err))

	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State)
}

// A bundle directory may have any name, that of a pattern too.
func TestScan_ABundleDirectoryMayHaveAnyName(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(t.TempDir(), "[*?")
	r, err := New(Config{BundleDir: dir, RestoreDir: f.restores, Keys: f.keys, TEE: f.tee, Kind: tee.ProviderSimulated,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	f.r = r
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "g.genome"), blob, 0o644))
	f.release(kid, dek, "any name")
	r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State)
}

// So may the directory of the restores: a daemon started again finds there
// what it restored, and removes nothing of it.
func TestNew_KeepsWhatItRestoredWhateverTheDirectoryIsCalled(t *testing.T) {
	for _, name := range []string{"restored", "restored[1]", "[*?", "restored\\"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c := f.r.cfg
			c.RestoreDir = filepath.Join(t.TempDir(), name)
			r, err := New(c)
			require.NoError(t, err)
			f.r = r
			blob, dek, kid := f.seal(adapter)
			require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome"), blob, 0o644))
			f.release(kid, dek, "any name")
			r.work(context.Background())
			require.Equal(t, StateRestored, f.record(kid).State)

			f.r, err = New(c)
			require.NoError(t, err)
			require.Equal(t, StateRestored, f.record(kid).State)
			require.DirExists(t, filepath.Join(c.RestoreDir, kid))
			require.NotContains(t, f.logs.String(), "genome tree without a receipt removed")
		})
	}
}

// Only a regular file with the bundles' suffix is looked at. One that is no
// bundle is said to be none once, and is not read again until it changes.
func TestScan_PassesOverWhatIsNoBundle(t *testing.T) {
	f := newFixture(t)
	blob, _, kid := f.seal(adapter)
	dir, other := filepath.Join(f.bundles, "dir.genome"), filepath.Join(f.bundles, "other.genome")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome.part"), blob, 0o644))
	require.NoError(t, os.WriteFile(other, []byte("something else"), 0o644))
	for range 2 {
		require.Empty(t, f.r.scan())
	}
	require.NotContains(t, f.r.index, dir)
	require.Equal(t, 1, strings.Count(f.logs.String(), "not a v3 genome bundle; ignored"), f.logs.String())
	require.NotContains(t, f.logs.String(), "cannot be read")
	require.NoError(t, os.WriteFile(other, blob, 0o644))
	require.Equal(t, map[string]string{kid: other}, f.r.scan())
}

// A bundle that cannot be read, or the directory, is not taken for something
// else, nor passed over in silence: the reason is said, and it is looked at
// again. A mode that is put right leaves a file's size and time as they were.
func TestScan_LooksAgainAtWhatItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files whatever their mode")
	}
	for name, closed := range map[string]func(dir, bundle string) (path string, mode os.FileMode, says string){
		"a bundle":          func(_, bundle string) (string, os.FileMode, string) { return bundle, 0, "open " + bundle },
		"the directory":     func(dir, _ string) (string, os.FileMode, string) { return dir, 0, "open " + dir },
		"what stands in it": func(dir, bundle string) (string, os.FileMode, string) { return dir, 0o600, "stat " + bundle },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			blob, dek, kid := f.seal(adapter)
			bundle := filepath.Join(f.bundles, "g.genome")
			require.NoError(t, os.WriteFile(bundle, blob, 0o644))
			f.release(kid, dek, "closed")
			path, mode, says := closed(f.bundles, bundle)
			was, err := os.Stat(path)
			require.NoError(t, err)
			require.NoError(t, os.Chmod(path, mode))
			t.Cleanup(func() { _ = os.Chmod(path, was.Mode()) })
			for range 3 {
				f.r.work(context.Background())
			}
			require.Equal(t, StateWaiting, f.record(kid).State)
			require.Equal(t, 1, strings.Count(f.logs.String(), "level=WARN"), f.logs.String())
			require.Contains(t, f.logs.String(), "a genome bundle cannot be read here; it is looked at again")
			require.Contains(t, f.logs.String(), says+": permission denied")

			require.NoError(t, os.Chmod(path, was.Mode()))
			now, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, was.ModTime(), now.ModTime())
			f.r.work(context.Background())
			require.Equal(t, StateRestored, f.record(kid).State)
		})
	}
}

// What cannot be read is said before a key comes for it: what is there when the
// daemon starts, and what comes later within a minute.
func TestRun_SaysWhatItCannotReadBeforeAKeyComes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		unread := func(name string) (said func() int) {
			path := filepath.Join(f.bundles, name)
			require.NoError(t, os.Symlink("nowhere", path)) // which nobody can read, root neither
			return func() int { synctest.Wait(); return strings.Count(f.logs.String(), "looked at again\" path="+path) }
		}
		first := unread("first.genome")
		ctx, cancel := context.WithCancel(t.Context())
		var runs sync.WaitGroup
		defer runs.Wait()
		defer cancel()
		runs.Go(func() { f.r.Run(ctx) })
		require.Equal(t, 1, first(), f.logs.String())
		later := unread("later.genome")
		time.Sleep(59 * time.Second)
		require.Equal(t, 0, later(), "no key waits: it is not looked all the time")
		time.Sleep(2 * time.Second)
		require.Equal(t, 1, later(), f.logs.String())
		require.Equal(t, 1, first(), "once is enough")
	})
}

// A bundle that was read once is not taken for one that can be read: what
// closes it may leave its size and its time as they were.
func TestScan_OpensEachBundleEveryTime(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files whatever their mode")
	}
	f := newFixture(t)
	blob, dek, kid := f.seal(adapter)
	path := filepath.Join(f.bundles, "g.genome")
	require.NoError(t, os.WriteFile(path, blob, 0o644))
	require.Equal(t, map[string]string{kid: path}, f.r.scan())
	require.NoError(t, os.Chmod(path, 0))
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })
	for range 2 {
		require.Empty(t, f.r.scan())
	}
	require.Equal(t, 1, strings.Count(f.logs.String(), "a genome bundle cannot be read here; it is looked at again"), f.logs.String())

	// Closed only after the scan, just as it is to be restored: the key waits.
	f.release(kid, dek, "closed since")
	f.r.restoreOne(kid, path)
	require.Equal(t, StateWaiting, f.record(kid).State)
	require.NotContains(t, f.logs.String(), "genome restore failed")
	require.NoError(t, os.Chmod(path, 0o644))
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State)
}

// A bundle that was read here, and is closed or gone when its key comes: at a
// server of a fleet the restore ends on it at once, under the TEE's signature,
// and the turn goes on at another server. A destination of its own waits for
// the bundle, as it does for one that has not come yet.
func TestWork_ABundleThatIsNotToBeHadAnyMore(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files whatever their mode")
	}
	other := func(t *testing.T, f *fixture, path string) {
		blob, _, _ := f.seal(map[string]string{"other.txt": "another genome"})
		require.NoError(t, os.WriteFile(path, blob, 0o644))
	}
	for name, c := range map[string]struct {
		lose func(t *testing.T, f *fixture, path string)
		says string
	}{
		"closed":                        {func(t *testing.T, _ *fixture, path string) { require.NoError(t, os.Chmod(path, 0)) }, "open the bundle directory/%s: permission denied"},
		"in a directory that is closed": {func(t *testing.T, f *fixture, _ string) { require.NoError(t, os.Chmod(f.bundles, 0)) }, "open the bundle directory/%s: permission denied"},
		"gone":                          {func(t *testing.T, _ *fixture, path string) { require.NoError(t, os.Remove(path)) }, "open the bundle directory/%s: no such file or directory"},
		"another is in its place":       {other, "the bundle directory/%s now carries key genome-"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, came := range []string{"in a ring", "of shares", "of one release"} {
				f := newFixture(t)
				blob, dek, kid := f.seal(modelGenome(t))
				path := filepath.Join(f.bundles, kid+".genome")
				require.NoError(t, os.WriteFile(path, blob, 0o644))
				require.Equal(t, map[string]string{kid: path}, f.r.scan(), "it is named to the custodians")
				t.Cleanup(func() { _ = os.Chmod(f.bundles, 0o755) })
				c.lose(t, f, path)
				switch came {
				case "in a ring":
					f.redeliver(kid, dek, 2, time.Now().Add(15*time.Minute))
				case "of shares":
					require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
					f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: time.Now().UTC(), Custody: assembledFrom()})
				default:
					f.release(kid, dek, "one release")
				}
				f.r.work(context.Background())

				failed, signed := f.r.Failure(kid)
				if came != "in a ring" {
					require.Equal(t, StateWaiting, f.record(kid).State, came)
					require.False(t, signed)
					require.NotContains(t, f.logs.String(), "genome restore failed")
					continue
				}
				require.Equal(t, StateFailed, f.record(kid).State)
				require.True(t, signed)
				require.Contains(t, string(failed.Failure), fmt.Sprintf(c.says, kid+".genome"))
				require.NotContains(t, string(failed.Failure), f.bundles)
			}
		})
	}
}

// A key of the ring whose bundle was never read here has none to end on.
func TestWork_AKeyOfTheRingWhoseBundleNeverCame(t *testing.T) {
	f := newFixture(t)
	_, dek, kid := f.seal(modelGenome(t))
	f.redeliver(kid, dek, 2, time.Now().Add(15*time.Minute))
	f.r.work(context.Background())
	require.Equal(t, StateWaiting, f.record(kid).State)
}

// It is said again where the reason is another, and where it comes again.
func TestScan_SaysAnewWhatItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files whatever their mode")
	}
	f := newFixture(t)
	blob, _, kid := f.seal(adapter)
	bundle := filepath.Join(f.bundles, "g.genome")
	require.NoError(t, os.WriteFile(bundle, blob, 0o000))
	t.Cleanup(func() { _ = os.Chmod(f.bundles, 0o755) })
	for i, step := range []struct {
		mode os.FileMode // of the directory
		says string
	}{
		{0o755, "open " + bundle},
		{0o600, "stat " + bundle},
		{0o755, "open " + bundle},
		{0, "open " + f.bundles},
		{0o755, "open " + bundle},
	} {
		f.logs.Reset()
		require.NoError(t, os.Chmod(f.bundles, step.mode))
		for range 2 {
			require.Empty(t, f.r.scan())
		}
		require.Equal(t, 1, strings.Count(f.logs.String(), "level=WARN"), "step %d: %s", i, f.logs.String())
		require.Contains(t, f.logs.String(), step.says+": permission denied")
	}
	f.logs.Reset()
	require.NoError(t, os.Chmod(bundle, 0o644))
	require.Equal(t, map[string]string{kid: bundle}, f.r.scan())
	require.Empty(t, f.logs.String())
	require.NoError(t, os.Chmod(f.bundles, 0o600)) // and one that was read before
	require.Empty(t, f.r.scan())
	require.Contains(t, f.logs.String(), "stat "+bundle+": permission denied")
	require.NoError(t, errors.Join(os.Chmod(f.bundles, 0o755), os.Chmod(bundle, 0)))
	require.Empty(t, f.r.scan())
	require.Contains(t, f.logs.String(), "open "+bundle+": permission denied")
}

// A file that has gone since the directory was listed is passed over. A link
// that leads nowhere is told: what it led to may be there again.
func TestLook_AtWhatIsListedAndNotThere(t *testing.T) {
	f := newFixture(t)
	blob, _, kid := f.seal(adapter)
	gone, link, to := filepath.Join(f.bundles, "gone.genome"), filepath.Join(f.bundles, "link.genome"), filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(gone, blob, 0o644))
	require.NoError(t, os.Symlink(to, link))
	entries, err := os.ReadDir(f.bundles)
	require.NoError(t, err)
	require.NoError(t, os.Remove(gone))
	for range 2 {
		require.Empty(t, f.r.look(entries, nil))
	}
	require.Equal(t, 1, strings.Count(f.logs.String(), "level=WARN"), f.logs.String())
	require.Contains(t, f.logs.String(), "stat "+link+": no such file or directory")
	require.NoError(t, os.WriteFile(to, blob, 0o644))
	require.Equal(t, map[string]string{kid: link}, f.r.scan())
}

// The next generation of a model may be as long as the one before it, and a
// file may come with the time of the one whose place it takes: either alone
// tells that it is another file.
func TestScan_LooksAgainAtAFileThatChanged(t *testing.T) {
	f := newFixture(t)
	one, _, oneKid := f.seal(adapter)
	two, _, twoKid := f.seal(adapter)
	path, size, at := filepath.Join(f.bundles, "model.genome"), max(len(one), len(two)), time.Now().Add(-time.Hour)
	for _, file := range []struct {
		blob []byte
		size int
		at   time.Time
		kid  string
	}{{one, size, at, oneKid}, {two, size, at.Add(time.Second), twoKid}, {one, size + 1, at.Add(time.Second), oneKid}} {
		require.NoError(t, os.WriteFile(path, append(slices.Clone(file.blob), make([]byte, file.size-len(file.blob))...), 0o644))
		require.NoError(t, os.Chtimes(path, file.at, file.at))
		require.Equal(t, map[string]string{file.kid: path}, f.r.scan())
	}
}

// The digest is that of the file as it is now, whether or not a scan has seen
// it so.
func TestDigest_OfAFileThatNoScanHasSeen(t *testing.T) {
	f := newFixture(t)
	path, at := filepath.Join(f.bundles, "model.genome"), time.Now().Add(-time.Hour)
	for range 2 {
		blob, _, _ := f.seal(adapter)
		require.NoError(t, os.WriteFile(path, blob, 0o644))
		at = at.Add(time.Second)
		require.NoError(t, os.Chtimes(path, at, at))
		sum, first, err := f.r.digest(path, int64(len(blob)))
		require.NoError(t, err)
		require.True(t, first)
		whole := sha256.Sum256(blob)
		require.Equal(t, hex.EncodeToString(whole[:]), sum)
	}
}

// A file that opens and does not read is not one without a header.
func TestHeaderKeyID_TellsWhatDoesNotRead(t *testing.T) {
	dir := t.TempDir()
	_, err := headerKeyID(filepath.Join(dir, "absent"))
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, err = headerKeyID(dir)
	require.ErrorContains(t, err, "read "+dir)
	short := filepath.Join(dir, "short")
	require.NoError(t, os.WriteFile(short, nil, 0o644))
	kid, err := headerKeyID(short)
	require.NoError(t, err)
	require.Empty(t, kid)
}

// --- restoreOne -----------------------------------------------------------

// Between the scan and the restore a bundle may be overwritten with something
// else, or be replaced by another genome's bundle. Each fails the restore with
// a reason, and no receipt is signed. One that is gone is waited for.
func TestRestoreOne_FailsWhenTheBundleChangedSinceTheScan(t *testing.T) {
	f := newFixture(t)
	_, dek, kid := f.seal(adapter)
	other, _, otherKid := f.seal(map[string]string{"other.txt": "other genome"})
	require.NotEqual(t, kid, otherKid)
	garbage := filepath.Join(f.bundles, "garbage.genome")
	require.NoError(t, os.WriteFile(garbage, []byte("not a bundle at all"), 0o644))
	otherPath := filepath.Join(f.bundles, "other.genome")
	require.NoError(t, os.WriteFile(otherPath, other, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	f.deliver(kid, "gone")
	f.r.restoreOne(kid, filepath.Join(f.bundles, "gone.genome"))
	require.Equal(t, StateWaiting, f.record(kid).State)

	cases := []struct {
		name string
		path string
		want string
	}{
		{"bundle overwritten with garbage", garbage, "bundle"},
		{"bundle now carries another key", otherPath, "now carries key " + otherKid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.deliver(kid, "changed-"+tc.name)
			f.r.restoreOne(kid, tc.path)
			rec := f.record(kid)
			require.Equal(t, StateFailed, rec.State)
			require.Contains(t, rec.Error, tc.want)
			// The error as the destination says it — in the record and in the
			// failure its TEE signs for every source — names its directories
			// by what they are (finding A8-6).
			failed, ok := f.r.Failure(kid)
			require.True(t, ok)
			var reason struct {
				Reason string `json:"reason"`
			}
			require.NoError(t, json.Unmarshal(failed.Failure, &reason))
			for _, said := range []string{rec.Error, reason.Reason} {
				require.NotContains(t, said, f.bundles)
				require.NotContains(t, said, f.restores)
			}
			require.Equal(t, tc.path, rec.Bundle)
			require.NotNil(t, rec.StartedAt)
			require.NotNil(t, rec.FinishedAt)
			signed, _, ok := f.r.Receipt(kid)
			require.True(t, ok)
			require.Nil(t, signed.Receipt)
			_, err := os.Stat(filepath.Join(f.restores, kid))
			require.True(t, os.IsNotExist(err), "nothing restored")
		})
	}
}

// --- sign -----------------------------------------------------------------

// quoteFailingTEE is a destination whose attestation device is down: it
// reports its measurement but cannot sign for anything.
type quoteFailingTEE struct{ inner *tee.Simulated }

var errNoQuote = errors.New("attestation device unavailable")

func (q quoteFailingTEE) Quote(tee.Nonce) (tee.Evidence, error) { return nil, errNoQuote }
func (q quoteFailingTEE) Measurement() tee.Measurement          { return q.inner.Measurement() }

// A restore the TEE cannot sign for is a failed restore: without a
// receipt the source will never take it as done, so the tree is not left
// behind either — a tree stands only beside its receipt — and the key is
// kept so a later release can try again.
func TestSign_FailsWhenTheTEECannotQuote(t *testing.T) {
	f := newFixture(t)
	r, err := New(Config{BundleDir: f.bundles, RestoreDir: f.restores, Keys: f.keys, Erase: f.keys.EraseSealing,
		TEE: quoteFailingTEE{inner: f.tee}, Kind: tee.ProviderSimulated, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	f.r = r
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome"), blob, 0o644))
	f.release(kid, dek, "no-quote")
	f.r.work(context.Background())

	rec := f.record(kid)
	require.Equal(t, StateFailed, rec.State)
	require.Contains(t, rec.Error, "receipt: quote")
	require.Contains(t, rec.Error, errNoQuote.Error())
	require.NoDirExists(t, filepath.Join(f.restores, kid), "no tree without a receipt")
	_, err = os.Stat(filepath.Join(f.restores, kid+receiptSuffix))
	require.True(t, os.IsNotExist(err), "no receipt")

	// The key was kept: released again to a destination whose TEE can
	// sign, the same bundle is restored and signed for.
	again, err := New(Config{BundleDir: f.bundles, RestoreDir: f.restores, Keys: f.keys, Erase: f.keys.EraseSealing,
		TEE: f.tee, Kind: tee.ProviderSimulated, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	f.r = again
	f.deliver(kid, "retry")
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State)
	require.Equal(t, adapter, readTree(t, filepath.Join(f.restores, kid)))
	require.FileExists(t, filepath.Join(f.restores, kid+receiptSuffix))
}

// A receipt that cannot be kept on disk is not served either: a restore
// whose receipt would vanish at the next restart is reported as failed.
func TestSign_FailsWhenTheReceiptCannotBeKept(t *testing.T) {
	f := newFixture(t)
	blob, dek, kid := f.seal(adapter)
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "g.genome"), blob, 0o644))
	// A directory squats on the receipt's path.
	require.NoError(t, os.MkdirAll(filepath.Join(f.restores, kid+receiptSuffix), 0o755))
	f.release(kid, dek, "no-save")
	f.r.work(context.Background())

	rec := f.record(kid)
	require.Equal(t, StateFailed, rec.State)
	require.Contains(t, rec.Error, "restorer: keep receipt")
	signed, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	require.Nil(t, signed.Receipt)
}

// --- the gate's own refusals -----------------------------------------------

// genomeFiles builds a model genome around fx; integer, when set, is
// genome.json's description of the integer door.
func genomeFiles(t *testing.T, fx []byte, integer map[string]any) map[string]string {
	t.Helper()
	sum := sha256.Sum256(fx)
	fixtures := map[string]any{"file": "fixtures.json", "sha256": "sha256:" + hex.EncodeToString(sum[:])}
	if integer != nil {
		fixtures["integer"] = integer
	}
	g, err := json.Marshal(map[string]any{
		"schema": "vault-genome/lora-genome/v1",
		"base": map[string]any{"name": "Qwen/Qwen2.5-0.5B-Instruct", "manifest": map[string]any{
			"files": map[string]string{"model.safetensors": "sha256:00"}, "digest": "sha256:base"}},
		"adapter":  map[string]any{"dir": "adapter", "weights_sha256": "sha256:cd"},
		"fixtures": fixtures,
	})
	require.NoError(t, err)
	return map[string]string{
		"genome.json":                       string(g),
		"fixtures.json":                     string(fx),
		"adapter/adapter_model.safetensors": "lora weights",
	}
}

// A genome whose model description cannot be read, whose fixtures do not
// match it, or whose integer references genome.json does not describe
// cannot be gated. With the gate required, each fails its restore with
// the reason; without, each is signed for without a verdict.
func TestGate_RefusesAGenomeItCannotRead(t *testing.T) {
	integerFx, err := json.Marshal(map[string]any{"schema": "vault-genome/lora-fixtures/v1", "fixtures": []map[string]any{
		{"id": "fx-000", "critical": true,
			"expected":         map[string]any{"dtype": "f32", "shape": []int{2}, "raw_b64": f32b64(1.5, -2)},
			"expected_integer": map[string]any{"dtype": "f32", "shape": []int{2}, "raw_b64": f32b64(1.375, -2.125)}},
	}})
	require.NoError(t, err)

	malformed := modelGenome(t)
	malformed["genome.json"] = "{"
	tampered := modelGenome(t)
	tampered["fixtures.json"] += " "

	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"genome.json malformed", malformed, "lora: genome.json"},
		{"fixtures do not match", tampered, "fixtures do not match the genome"},
		{"undescribed integer references", genomeFiles(t, integerFx, nil), "integer references genome.json does not describe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, kid := restoreWith(t, &GateConfig{Command: []string{"true"}, Required: true}, tc.files)
			rec := f.record(kid)
			require.Equal(t, StateFailed, rec.State)
			require.Contains(t, rec.Error, tc.want)
			signed, _, _ := f.r.Receipt(kid)
			require.Nil(t, signed.Receipt)

			f, kid = restoreWith(t, &GateConfig{Command: []string{"true"}}, tc.files)
			require.Equal(t, StateRestored, f.record(kid).State)
			require.Nil(t, verified(t, f, kid).Gate)
		})
	}
}
