// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package integration

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// pageCommand is a command of one of our programs in a block of an
// operator's page: the program, the words after its name up to the first
// flag, and the flags.
type pageCommand struct {
	program      string
	words, flags []string
}

var (
	commandWord = regexp.MustCompile(`^[a-z][a-z-]*$`)
	commandFlag = regexp.MustCompile(`^--?([a-z][a-z0-9-]*)(=.*)?$`)
	assignment  = regexp.MustCompile(`^[A-Z_]+=`)
)

// shellCommands are the commands of a line of shell, each in its words: those
// between |, & and ;, and those within $( ). What stands in quotes is of one
// word, and a comment ends the line.
func shellCommands(line string) [][]string {
	var (
		out   [][]string
		words []string
		word  strings.Builder
		begun bool
		quote byte
	)
	endWord := func() {
		if begun {
			words = append(words, word.String())
		}
		word.Reset()
		begun = false
	}
	endCommand := func() {
		if endWord(); len(words) > 0 {
			out = append(out, words)
		}
		words = nil
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote != '\'' && strings.HasPrefix(line[i:], "$("):
			inner := line[i+2:]
			end := len(inner)
			for at, depth := 0, 1; at < len(inner); at++ {
				if inner[at] == '(' {
					depth++
				} else if inner[at] == ')' {
					depth--
				}
				if depth == 0 {
					end = at
					break
				}
			}
			out = append(out, shellCommands(inner[:end])...)
			begun, i = true, i+2+end
		case quote != 0:
			word.WriteByte(c)
		case c == '\'' || c == '"':
			quote, begun = c, true
		case c == ' ' || c == '\t':
			endWord()
		case c == '#' && !begun:
			i = len(line)
		case c == '|' || c == '&' || c == ';':
			endCommand()
		default:
			word.WriteByte(c)
			begun = true
		}
	}
	endCommand()
	return out
}

// commandsOf reads the commands of our programs in the blocks of a page an
// operator is to copy into a shell.
func commandsOf(page string, ours map[string]string) []pageCommand {
	before := []string{"sudo", "exec", "nohup", "if", "then", "else", "while", "do", "!"}
	var out []pageCommand
	for i, part := range strings.Split(page, "\n```") {
		block, in := strings.CutPrefix(part, "bash\n")
		if i == 0 || !in {
			continue
		}
		for _, line := range strings.Split(strings.ReplaceAll(block, "\\\n", " "), "\n") {
			for _, words := range shellCommands(line) {
				for len(words) > 0 && (slices.Contains(before, words[0]) || assignment.MatchString(words[0])) {
					words = words[1:]
				}
				if len(words) == 0 || ours[filepath.Base(words[0])] == "" {
					continue
				}
				c := pageCommand{program: filepath.Base(words[0])}
				named := false // an argument has come: no command's name is after it
				for _, w := range words[1:] {
					if flag := commandFlag.FindStringSubmatch(w); flag != nil {
						c.flags = append(c.flags, flag[1])
					} else if !named && len(c.flags) == 0 && commandWord.MatchString(w) {
						c.words = append(c.words, w)
					} else {
						named = true
					}
				}
				out = append(out, c)
			}
		}
	}
	return out
}

// What an operator's page has the operator run is what the programs take:
// each command of ours in a block to copy is one the program has, by its own
// help, with every flag the page gives it.
func TestOperatorPages_NameWhatTheProgramsTake(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	ours := map[string]string{"sagvd": bins.sagvd, "acpctl": bins.acpctl, "acp-bootstrap": bins.bootstrap, "acp-compute": bins.worker,
		"acp-keygen": bins.keygen, "vgconsole": bins.console}
	help := map[string]string{}
	seen := 0
	pages := filepath.Join(root, "docs", "operator")
	err = filepath.WalkDir(pages, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".md" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		page, _ := filepath.Rel(pages, path)
		for _, c := range commandsOf(string(raw), ours) {
			seen++
			name := strings.Join(append([]string{c.program}, c.words...), " ")
			says, asked := help[name]
			if !asked {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				out, _ := exec.CommandContext(ctx, ours[c.program], append(slices.Clone(c.words), "-h")...).CombinedOutput()
				cancel()
				says = string(out)
				help[name] = says
			}
			// The help of a command begins with its usage, or with its name and
			// what it does.
			first, _, _ := strings.Cut(says, "\n")
			usage := strings.HasPrefix(strings.ToLower(first), "usage") && strings.Contains(first, strings.Join(c.words, " "))
			if !usage && !strings.HasPrefix(first, name+" ") {
				t.Errorf("%s: the program has no command %q; its help begins %q", page, name, first)
				continue
			}
			for _, flag := range c.flags {
				if !regexp.MustCompile(`(^|[\s(|\[])--?` + regexp.QuoteMeta(flag) + `\b`).MatchString(says) {
					t.Errorf("%s: %s takes no flag -%s", page, name, flag)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 40 {
		t.Fatalf("%d commands of ours were read in %s", seen, pages)
	}
}
