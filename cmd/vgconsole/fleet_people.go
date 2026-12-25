// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// Whom the operator lets watch their fleet, from a terminal (ADR 0046). Each
// machine that keeps the fleet's keys has a people list of its own: what is
// done here is done on every one of them, and said of each that did not do
// it.

// peopleCmds are the program's commands about people, by their names.
var peopleCmds = map[string]func(args []string, out io.Writer) error{
	"key": keyCmd, "invite": inviteCmd, "people": peopleCmd, "remove": removeCmd,
}

// peopleFlags are the flags of one of them, with the one all of them have.
func peopleFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet("vgconsole "+name, flag.ContinueOnError)
	return fs, fs.String("data-dir", "", "This person's directory (default: the user's configuration directory)")
}

// watched is the console in that directory, and the fleet it has the pass of.
func watched(dataDir string) (*fleet, error) {
	dir, err := consoleDir(dataDir)
	if err != nil {
		return nil, err
	}
	app, err := newApp(dir)
	if err != nil {
		return nil, err
	}
	if app.fleet == nil {
		return nil, fmt.Errorf("%s has no pass of a fleet: open one first", dir)
	}
	return app.fleet, nil
}

// keyCmd prints this person's public key, as the operator of a fleet has it
// in crosscloud.operator_stop.public_key_path of every custodian.
func keyCmd(args []string, out io.Writer) error {
	fs, dataDir := peopleFlags("key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := consoleDir(*dataDir)
	if err != nil {
		return err
	}
	app, err := newApp(dir)
	if err != nil {
		return err
	}
	pem, err := crypto.PublicKeyPEMSuite(crypto.SuiteEd25519, app.publicKey())
	if err != nil {
		return err
	}
	_, err = out.Write(pem)
	return err
}

// answered is what one machine of the custody came to when it was asked.
type answered struct {
	*machine
	raw []byte
	err error
}

// everyMachine asks every machine of the custody the same, at once.
func (f *fleet) everyMachine(method, path string, in any) ([]answered, error) {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return nil, err
		}
	}
	came := make([]answered, len(f.machines))
	var asked sync.WaitGroup
	for i, m := range f.machines {
		asked.Go(func() {
			raw, err := m.call(context.Background(), method, path, body, maxAnswer)
			came[i] = answered{m, raw, err}
		})
	}
	asked.Wait()
	return came, nil
}

// undone says which machines did not do what every one of them was asked.
func undone(came []answered) error {
	var failed []error
	for _, a := range came {
		if a.err != nil {
			failed = append(failed, fmt.Errorf("%s (%s): %w", a.id, a.at, a.err))
		}
	}
	return errors.Join(failed...)
}

// inviteCmd has every machine make a code that lets one person in, once, and
// writes the pass of the fleet with those codes in it.
func inviteCmd(args []string, out io.Writer) error {
	fs, dataDir := peopleFlags("invite")
	name := fs.String("name", "", "The person's name, as the record will have it")
	role := fs.String("role", string(console.RoleViewer), "viewer: sees the fleet; owner: invites people and takes them off too")
	file := fs.String("out", "", "The pass to write, for that person alone: whoever opens it first is let in")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *file == "" || fs.NArg() > 0 || (console.Role(*role) != console.RoleViewer && console.Role(*role) != console.RoleOwner) {
		return errors.New("invite --name NAME [--role viewer|owner] --out FILE")
	}
	f, err := watched(*dataDir)
	if err != nil {
		return err
	}
	// The file is there before any code is made: a code that is written
	// nowhere lets somebody in all the same.
	made, err := os.OpenFile(*file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	pass, until, missing, err := f.invite(console.InviteRequest{Name: *name, Role: console.Role(*role)})
	if err == nil {
		_, err = made.Write(pass)
	}
	if err = errors.Join(err, made.Close()); err != nil {
		return errors.Join(err, os.Remove(*file))
	}
	fmt.Fprintf(out, "%s: the pass of %s (%s), for one person and until %s\n", *file, *name, *role, until.Local().Format("2006-01-02 15:04"))
	if missing != nil {
		return fmt.Errorf("the pass does not let them in at these machines; invite them again once those answer:\n%w", missing)
	}
	return nil
}

// invite is a pass of this fleet with a code of every machine that made one:
// good until then, and missing says which made none. Where the custodians
// that did are too few to show anybody the fleet, there is no pass.
func (f *fleet) invite(whom console.InviteRequest) (raw []byte, until time.Time, missing, err error) {
	came, err := f.everyMachine(http.MethodPost, "/v1/console/invites", whom)
	if err != nil {
		return nil, until, nil, err
	}
	pass, showing := f.pass, 0
	pass.Machines = nil
	for i := range came {
		a, code := &came[i], console.InviteResponse{}
		if a.err == nil {
			a.err = json.Unmarshal(a.raw, &code)
		}
		if a.err == nil {
			if until.IsZero() || code.ExpiresAt.Before(until) {
				until = code.ExpiresAt
			}
			if f.placed(i) {
				showing++
			}
		}
		pass.Machines = append(pass.Machines, console.FleetMachine{SigningKeyID: a.id, Address: a.at, InviteCode: code.Code})
	}
	missing = undone(came)
	if showing < f.pass.Policy().Custody.Threshold {
		return nil, until, nil, fmt.Errorf("no pass is written, as too few custodians made a code for it:\n%w", missing)
	}
	raw, err = json.MarshalIndent(pass, "", "  ")
	return append(raw, '\n'), until, missing, err
}

// peopleCmd prints whom the machines let in: each person once, with the
// machines that know them.
func peopleCmd(args []string, out io.Writer) error {
	fs, dataDir := peopleFlags("people")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := watched(*dataDir)
	if err != nil {
		return err
	}
	came, err := f.everyMachine(http.MethodGet, "/v1/console/people", nil)
	if err != nil {
		return err
	}
	type known struct {
		console.Person
		at []string
	}
	var people []*known
	for i, a := range came {
		var list console.PeopleList
		if a.err == nil {
			came[i].err = json.Unmarshal(a.raw, &list)
		}
		for _, p := range list.People {
			at := slices.IndexFunc(people, func(k *known) bool {
				return k.PublicKeyHex == p.PublicKeyHex && k.Name == p.Name && k.Role == p.Role
			})
			if at < 0 {
				at, people = len(people), append(people, &known{Person: p})
			}
			people[at].at = append(people[at].at, a.id)
		}
	}
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tROLE\tSINCE\tKEY\tLET IN BY")
	for _, p := range people {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Role, p.AddedAt.Local().Format("2006-01-02 15:04"), p.PublicKeyHex, strings.Join(p.at, ", "))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	return undone(came)
}

// removeCmd has every machine take one person off its list. A machine that
// does not know them has nothing to take off.
func removeCmd(args []string, out io.Writer) error {
	fs, dataDir := peopleFlags("remove")
	key := fs.String("key", "", "The person's key, as vgconsole people prints it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" || fs.NArg() > 0 {
		return errors.New("remove --key KEY")
	}
	f, err := watched(*dataDir)
	if err != nil {
		return err
	}
	came, err := f.everyMachine(http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: *key})
	if err != nil {
		return err
	}
	removed := 0
	for i, a := range came {
		var said *apiError
		switch {
		case a.err == nil:
			removed++
		case errors.As(a.err, &said) && said.Status == http.StatusNotFound:
			came[i].err = nil
		}
	}
	if err := undone(came); err != nil {
		return fmt.Errorf("taken off at %d machines, and not at these; run it again once they answer:\n%w", removed, err)
	}
	if removed == 0 {
		return errors.New("no machine knows that key")
	}
	fmt.Fprintf(out, "taken off at %d of %d machines, and unknown to the others\n", removed, len(came))
	return nil
}
