// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The audit log is a host's only memory of the operator's newest stop list
// and of who signed it (ADR 0010), and revocation.Named is what reads both out
// of a record. A record that names a list and is not known there would let an
// older one, another of its serial, or one under another key be put in its
// place: no later than the next start of the daemon it is forgotten. So every
// type of the product's own code that carries any of it stands here, by its
// fields that do, with the records it goes into, and is read back.
var stopFields = map[string]struct {
	fields  string
	kinds   []audit_event.Kind
	payload string // with 7 as the serial, d7 as the digest, n7 as the signer's name and k7 as the digest of their key
	apart   string // why it goes into no record
}{
	"internal/vault/orchestration/flow.go trustEvaluatedPayload": {fields: "Under",
		kinds: []audit_event.Kind{audit_event.KindTrustEvaluated}, payload: `{"stop_serial":7,"stop_sha256":"d7","stop_key_id":"n7","stop_key_sha256":"k7"}`},
	"internal/vault/orchestration/flow.go releaseDecidedPayload": {fields: "Under",
		kinds: []audit_event.Kind{audit_event.KindReleaseDecided}, payload: `{"stop_serial":7,"stop_sha256":"d7","stop_key_id":"n7","stop_key_sha256":"k7"}`},
	"internal/vault/failover/executor.go decidedPayload": {fields: "Under",
		kinds: []audit_event.Kind{audit_event.KindFailoverDecided}, payload: `{"stop_serial":7,"stop_sha256":"d7","stop_key_id":"n7","stop_key_sha256":"k7"}`},
	"internal/vault/failover/progress.go notCompletedPayload": {fields: "Under",
		kinds: []audit_event.Kind{audit_event.KindFailoverNotCompleted}, payload: `{"stop_serial":7,"stop_sha256":"d7","stop_key_id":"n7","stop_key_sha256":"k7"}`},
	"internal/vault/kms/coordinator.go keyReleaseAuthorizedPayload": {fields: "PolicyList",
		kinds: []audit_event.Kind{audit_event.KindKeyReleaseAuthorized}, payload: `{"policy_version":"v;revocation=7","stop_sha256":"d7","stop_key_id":"n7","stop_key_sha256":"k7"}`},
	"internal/vault/kms/coordinator.go keyReleaseDeniedPayload": {fields: "PolicyList",
		kinds: []audit_event.Kind{audit_event.KindKeyReleaseDenied}, payload: `{"policy_version":"v;revocation=7","stop_sha256":"d7","stop_key_id":"n7","stop_key_sha256":"k7"}`},
	"internal/vault/redeal/hearing/hearing.go removalRef": {fields: "ListSerial ListKeyID ListKeySHA256",
		kinds:   []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianHeard},
		payload: `{"removal":{"list_serial":7,"list_sha256":"d7","list_key_id":"n7","list_key_sha256":"k7"}}`},
	"internal/console/console.go ActionPayload": {fields: "Under",
		kinds: []audit_event.Kind{audit_event.KindConsoleAction}, payload: `{"action":"invite_made","stop_serial":7,"stop_sha256":"d7","stop_key_id":"n7","stop_key_sha256":"k7"}`},
	"cmd/sagvd/audit_returnpath.go segmentClosed": {fields: "OperatorStop",
		kinds: []audit_event.Kind{audit_event.KindAuditSegmentClosed}, payload: `{"operator_stop":{"serial":7,"digest":"d7","holder":{"signs_as":"n7","key_sha256":"k7"}}}`},

	"internal/vault/kms/policy.go PolicyList":            {fields: "StopSHA256 StopKeyID StopKeySHA256", apart: "what a policy goes by; its records embed it"},
	"cmd/sagvd/config.go Config":                         {fields: "OperatorStop", apart: "where the daemon's configuration has the list"},
	"cmd/sagvd/config.go CrossCloudConfig":               {fields: "OperatorStop", apart: "where the configuration has the list"},
	"cmd/sagvd/crosscloud_cmd.go coordinationOutput":     {fields: "StopSerial", apart: "what the command prints"},
	"cmd/sagvd/failover_cmd.go failoverOutput":           {fields: "StopSerial", apart: "what the command prints"},
	"internal/vault/trust/trust.go Decision":             {fields: "Under", apart: "what the flow is told; its records are TRUST_EVALUATED and RELEASE_DECIDED"},
	"internal/vault/failover/executor.go DecisionReport": {fields: "StopSerial", apart: "what a run answers its caller; its record is FAILOVER_DECIDED"},
	"internal/genome/sentinel/records.go Heartbeat":      {fields: "StopSerial", apart: "a server's heartbeat, in its outbox: the sentinel keeps the serial there"},
	"internal/genome/sentinel/statement.go Statement":    {fields: "StopSerial", apart: "a server's statement, sent and in no log"},
	"cmd/vgconsole/plain.go Overview":                    {fields: "StopSerial", apart: "what a person's own computer shows them"},
}

func Test_TheRecordsThatNameTheStopListAreKnown(t *testing.T) {
	root := locateModuleRoot(t)
	names := []string{"stop_serial", "stop_sha256", "stop_key_id", "stop_key_sha256", "list_serial", "list_key_id", "list_key_sha256", "operator_stop_serial", "operator_stop"}
	found := map[string][]string{} // the fields of each type
	for _, dir := range []string{"internal", "cmd", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if rel == "internal/vault/revocation/newest.go" { // Named itself
				return nil
			}
			in := "" // the type or the function that the field stands in
			for _, decl := range file.Decls {
				ast.Inspect(decl, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.FuncDecl:
						in = n.Name.Name
					case *ast.TypeSpec:
						in = n.Name.Name
					case *ast.StructType:
						for _, f := range n.Fields.List {
							tag := ""
							if f.Tag != nil {
								tag, err = strconv.Unquote(f.Tag.Value)
								if err != nil {
									t.Errorf("%s: %s: %v", rel, f.Tag.Value, err)
								}
							}
							of := lastName(f.Type)
							if star, ok := f.Type.(*ast.StarExpr); ok {
								of = lastName(star.X)
							}
							if len(f.Names) == 0 {
								f.Names = []*ast.Ident{{Name: of}}
							}
							name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
							list := of == "Under" || of == "PolicyList" // revocation.Under and kms.PolicyList are the list by its names
							for _, field := range f.Names {
								if slices.Contains(names, name) || list && field.IsExported() {
									found[rel+" "+in] = append(found[rel+" "+in], field.Name)
								}
							}
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for at, fields := range found {
		if known := stopFields[at].fields; known != strings.Join(fields, " ") {
			t.Errorf("%s names the operator's stop list by %q, and is known here for %q: say which records it goes into, and have revocation.Named read them", at, fields, known)
		}
	}
	for at, field := range stopFields {
		if found[at] == nil {
			t.Errorf("%s does not name the operator's stop list", at)
		}
		if (len(field.kinds) == 0) == (field.apart == "") {
			t.Errorf("%s goes into records, or it says why it goes into none", at)
		}
		for _, kind := range field.kinds {
			got := revocation.Named(audit_event.AuditEvent{Kind: kind, Payload: json.RawMessage(field.payload)})
			if want := (revocation.Under{StopSerial: 7, StopSHA256: "d7", StopKeyID: "n7", StopKeySHA256: "k7"}); got.Under() != want {
				t.Errorf("%s: a %s that names list 7, and who signed it, is read as naming %+v", at, kind, got.Under())
			}
		}
	}
}
