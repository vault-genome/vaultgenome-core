// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build ignore

// What each rule of rules.yml finds, and what it leaves alone. The check asks
// the rules about this file before it asks them about the tree: a rule that
// finds nothing here would find nothing anywhere. No program has it.
package rules

func seals(s tee.Sealer, secret, aad []byte) {
	// ruleid: vg-seal-without-aad
	_, _ = s.Seal(secret, nil)
	// ruleid: vg-seal-without-aad
	_, _ = s.Seal(secret, []byte{})
	// ok: vg-seal-without-aad
	_, _ = s.Seal(secret, aad)
}

func says(name string, err, errRead, readErr error, r result) []error {
	return []error{
		// ruleid: vg-errorf-string-on-error
		fmt.Errorf("rules: %s", err),
		// ruleid: vg-errorf-string-on-error
		fmt.Errorf("rules: %s was not read: %s", name, errRead),
		// ruleid: vg-errorf-string-on-error
		fmt.Errorf("rules: %d of %s: %s", 12, name, readErr),
		// ruleid: vg-errorf-string-on-error
		fmt.Errorf("rules: %s", r.err),
		// ok: vg-errorf-string-on-error
		fmt.Errorf("rules: %s was not read: %w", name, err),
		// ok: vg-errorf-string-on-error
		fmt.Errorf("rules: %s has no name", name),
		// ok: vg-errorf-string-on-error
		fmt.Errorf("rules: %s is closed (%v)", name, err),
	}
}

func asks(clock shared_time.Clock, until time.Time) time.Duration {
	// ruleid: vg-direct-time-now
	at := time.Now()
	// ruleid: vg-direct-time-now
	took := time.Since(at)
	// ruleid: vg-direct-time-now
	left := time.Until(until)
	// ok: vg-direct-time-now
	return clock.Now().Sub(at) + took + left
}

func runs(ctx context.Context, command string, words []string) []*exec.Cmd {
	return []*exec.Cmd{
		// ruleid: vg-exec-command-shell-string
		exec.Command("sh", "-c", command),
		// ruleid: vg-exec-command-shell-string
		exec.CommandContext(ctx, "/bin/sh", "-c", command),
		// ruleid: vg-exec-command-shell-string
		exec.CommandContext(ctx, "bash", "-c", "cat "+command),
		// ok: vg-exec-command-shell-string
		exec.CommandContext(ctx, words[0], words[1:]...),
	}
}

func reads() (string, bool) {
	// ruleid: vg-getenv-fallback
	level := os.Getenv("VG_LEVEL")
	// ruleid: vg-getenv-fallback
	_, set := os.LookupEnv("VG_SET")
	return level, set
}

func writes(name string, to io.Writer, from io.Reader) {
	// ruleid: vg-no-raw-write
	_ = os.WriteFile(name, nil, 0o600)
	// ruleid: vg-no-raw-write
	_, _ = os.OpenFile(name, os.O_WRONLY, 0o600)
	// ruleid: vg-no-raw-write
	_, _ = os.Create(name)
	// ruleid: vg-no-raw-write
	_, _ = os.CreateTemp("", name)
	// ruleid: vg-no-raw-write
	_ = ioutil.WriteFile(name, nil, 0o600)
	// ruleid: vg-no-raw-write
	_, _ = io.Copy(to, from)
	// ruleid: vg-no-raw-write
	_, _ = io.CopyBuffer(to, from, nil)
	// ok: vg-no-raw-write
	_, _ = os.ReadFile(name)
}

func leaves() {
	// ruleid: vg-todo-without-ticket
	// TODO: say what is left
	// ruleid: vg-todo-without-ticket
	// FIXME: say what is wrong
	// ok: vg-todo-without-ticket
	// TODO [VG-12]: say what is left
}

func fails(name string, err error) []error {
	said := fmt.Sprintf("%s was not read: %v", name, err)
	return []error{
		// ruleid: vg-error-cause-twice
		shared_errors.Operational("code", fmt.Sprintf("%s was not read: %v", name, err), err),
		// ruleid: vg-error-cause-twice
		shared_errors.Structural("code", fmt.Sprintf("%s was not read: %s", name, err.Error()), err),
		// ruleid: vg-error-cause-twice
		shared_errors.Integrity("code", "not read: "+err.Error(), err),
		// ruleid: vg-error-cause-twice
		shared_errors.Authority("code", err.Error(), err),
		// ruleid: vg-error-cause-twice
		shared_errors.Incident("code", said, err),
		// ok: vg-error-cause-twice
		shared_errors.Operational("code", fmt.Sprintf("%s was not read", name), err),
	}
}
