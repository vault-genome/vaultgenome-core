// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The bar over each system's window is of the paper of the page under it, by
// day and by night: the page says the two colours, and each window has them in
// the words of its own language.
func TestTheBarIsOfThePagesPaper(t *testing.T) {
	page, err := os.ReadFile("../../cmd/vgconsole/ui/fleet.html")
	require.NoError(t, err)
	paper := regexp.MustCompile(`--paper:#([0-9a-f]{6});`).FindAllSubmatch(page, -1)
	require.Len(t, paper, 2, "the page's paper, by day and by night")
	for file, says := range map[string]func(r, g, b int) string{
		"linux/main.c":     func(r, g, b int) string { return fmt.Sprintf(`"#%02x%02x%02x"`, r, g, b) },
		"windows/main.cpp": func(r, g, b int) string { return fmt.Sprintf("RGB(0x%02x, 0x%02x, 0x%02x)", r, g, b) },
		"macos/main.swift": func(r, g, b int) string {
			return fmt.Sprintf("NSColor(srgbRed: %.3f, green: %.3f, blue: %.3f, alpha: 1)", float64(r)/255, float64(g)/255, float64(b)/255)
		},
	} {
		source, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, p := range paper {
			var r, g, b int
			_, err := fmt.Sscanf(string(p[1]), "%02x%02x%02x", &r, &g, &b)
			require.NoError(t, err)
			require.Equal(t, 1, strings.Count(string(source), says(r, g, b)), "%s: %s, the page's #%s", file, says(r, g, b), p[1])
		}
	}
}
