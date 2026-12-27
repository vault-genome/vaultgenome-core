//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// What scripts/hardware-test/console plays against two servers in two regions,
// played against two of this machine: every button of the console and every
// refusal, a model's move between them, and the console's check once the first
// server has started again. Of a real server the drill asks one thing more, a
// chip that is not simulated: that alone fails here. So a fault of the kit's
// own program shows before a machine is paid for.
func TestLiveDaemons_TheConsolesDrill(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	console := filepath.Join(dir, "vgconsole")
	build := exec.Command("go", "build", "-tags", "drill", "-o", console, "./cmd/vgconsole")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the kit's vgconsole does not build: %v\n%s", err, out)
	}

	type server struct {
		out, health, pass string
		sagvd             *proc
	}
	start := func(s *server) {
		s.sagvd = startProc(t, "sagvd", bins.sagvd, "-config", filepath.Join(s.out, "sagvd.json"))
		waitReady(t, s.sagvd, s.health)
	}
	servers := map[string]*server{}
	for _, name := range []string{"first", "second"} {
		listen, health, worker := loopback(t), loopback(t), loopback(t)
		s := &server{out: filepath.Join(dir, name), health: "http://" + health + "/readyz", pass: filepath.Join(dir, name+".vgpass")}
		acpctl(t, "provision", "--out", s.out, "--bin-dir", filepath.Dir(bins.sagvd), "--provider", "simulated", "--insecure-simulation",
			"--door-command", bins.fakedoor, "--console-listen", listen, "--vault-listen", loopback(t), "--api-listen", loopback(t),
			"--vault-health", health, "--worker-health", worker)
		if name == "first" {
			acpctl(t, "genome", "seal", "--content-dir", writeModelGenome(t, true), "--output", filepath.Join(s.out, "genomes", "gen-0.genome"),
				"--key-out", filepath.Join(s.out, "genomes", "gen-0.key"))
		}
		start(s)
		w := startProc(t, "acp-compute", bins.worker, "-config", filepath.Join(s.out, "acp-compute.json"))
		waitReady(t, w, "http://"+worker+"/healthz")
		acpctl(t, "console", "invite", "--sagvd-config", filepath.Join(s.out, "sagvd.json"), "--worker-config", filepath.Join(s.out, "acp-compute.json"),
			"--address", listen, "--label", "the "+name, "--name", "Drill Owner", "--role", "owner", "--out", s.pass)
		servers[name] = s
	}

	people, record := filepath.Join(dir, "people"), filepath.Join(dir, "record")
	said, err := exec.Command(console, "drill", "--pass", servers["first"].pass, "--second", servers["second"].pass, "--out", record, "--work", people).CombinedOutput()
	if err == nil {
		t.Fatalf("a drill against simulated chips passes:\n%s", said)
	}
	var steps []struct {
		Step string `json:"step"`
		OK   bool   `json:"ok"`
	}
	raw, err := os.ReadFile(filepath.Join(record, "drill.json"))
	if err == nil {
		err = json.Unmarshal(raw, &steps)
	}
	if err != nil {
		t.Fatalf("the drill's record: %v\n%s", err, said)
	}
	var failed []string
	for _, s := range steps {
		if !s.OK {
			failed = append(failed, s.Step)
		}
	}
	// It is the last step, and what ends a drill before it is a failed one.
	if !slices.Equal(failed, []string{"the provider is a real one"}) {
		t.Fatalf("failed %q:\n%s", failed, said)
	}

	servers["first"].sagvd.stop()
	start(servers["first"])
	if out, err := exec.Command(console, "check", "--data-dir", filepath.Join(people, "owner"), "--lang", "ru").CombinedOutput(); err != nil {
		t.Fatalf("the owner's check once the first server started again: %v\n%s", err, out)
	}
}
