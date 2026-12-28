// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The images are made from what others publish, by its digest, and a digest
// does not move by itself: from 2026-10-13 to 2026-12-27 the worker's image
// stood on the Python image of October, without the fixes that Debian and
// Python had made since, and nothing said so. Each folder with a Dockerfile
// is one that Dependabot looks into every week, and what it asks for is built
// and used before it is merged (.github/workflows/images.yml).

var (
	fromLine = regexp.MustCompile(`(?m)^FROM (\S+)(?: AS \S+)?$`)
	pinned   = regexp.MustCompile(`^([a-z0-9./-]+):([A-Za-z0-9._-]+)@(sha256:[0-9a-f]{64})$`)
	userLine = regexp.MustCompile(`(?m)^USER (.+)$`)
	notRoot  = regexp.MustCompile(`^[1-9][0-9]*:[1-9][0-9]*$`)
	goLine   = regexp.MustCompile(`(?m)^go ([0-9.]+)$`)
)

func TestImages_StandOnPinnedBasesThatAreAskedForAgain(t *testing.T) {
	root := locateModuleRoot(t)
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err)
		return string(raw)
	}
	language := goLine.FindStringSubmatch(read("go.mod"))
	require.NotNil(t, language)

	var folders []string
	builds := read(".github/workflows/images.yml") + read("deploy/compose/docker-compose.yml")
	bases := map[string]string{} // name:tag -> digest
	require.NoError(t, fs.WalkDir(os.DirFS(root), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && slices.Contains([]string{".git", "evidence", "node_modules", "testdata"}, d.Name()):
			return fs.SkipDir
		case d.IsDir() || !strings.HasPrefix(d.Name(), "Dockerfile"):
			return nil
		}
		folders = append(folders, "/"+strings.TrimPrefix(path.Dir(p), "."))
		built := p
		if p == "Dockerfile" {
			built = "docker build -t vaultgenome .\n"
		}
		assert.Contains(t, builds, built, "%s: nothing builds it before a release does", p)
		file := read(p)
		stages := fromLine.FindAllStringSubmatchIndex(file, -1)
		if !assert.Len(t, stages, strings.Count("\n"+file, "\nFROM "), "%s: a base that this test does not read", p) || !assert.NotEmpty(t, stages, p) {
			return nil
		}
		for _, at := range stages {
			base := pinned.FindStringSubmatch(file[at[2]:at[3]])
			if !assert.NotNil(t, base, "%s: a base without its tag and its digest: %s", p, file[at[2]:at[3]]) {
				continue
			}
			tag := base[1] + ":" + base[2]
			if was, known := bases[tag]; known {
				assert.Equal(t, was, base[3], "%s: %s is another image elsewhere", p, tag)
			}
			bases[tag] = base[3]
			if base[1] == "golang" {
				assert.True(t, strings.HasPrefix(base[2], language[1]+"-"), "%s: go.mod says %s, the builder is %s", p, language[1], tag)
			}
		}
		// Who runs is the last that the last stage says.
		if users := userLine.FindAllStringSubmatch(file[stages[len(stages)-1][0]:], -1); assert.NotEmpty(t, users, "%s: the image does not say who runs in it", p) {
			assert.Regexp(t, notRoot, users[len(users)-1][1], "%s: who runs in the image, by numbers and not root", p)
		}
		return nil
	}))
	require.NotEmpty(t, folders)

	_, docker, asks := strings.Cut(read(".github/dependabot.yml"), "\n  - package-ecosystem: docker\n")
	require.True(t, asks, "nothing asks for newer base images")
	docker, _, _ = strings.Cut(docker, "\n  - package-ecosystem: ")
	_, list, _ := strings.Cut(docker, "    directories:\n")
	var asked []string
	for _, line := range strings.Split(list, "\n") {
		folder, more := strings.CutPrefix(line, "      - ")
		if !more {
			break
		}
		asked = append(asked, folder)
	}
	slices.Sort(folders)
	slices.Sort(asked)
	assert.Equal(t, folders, asked, "the folders with a Dockerfile, and those that Dependabot looks into")
}
