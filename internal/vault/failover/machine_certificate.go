// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

// Presented is a certificate a machine of a fleet presents: the setting that
// names its file, and the file. A server and a custodian present one when they
// are asked, and one when they ask.
type Presented struct{ Setting, File string }

// CheckPresented refuses a policy that outlives a certificate the machine
// presents (ADR 0044, decision 2): one of those, or an authority's between it
// and the root, in the same file.
//
// A machine reads its certificates as it starts, and under a policy it may run
// to that policy's end. On the day a certificate ends every other machine
// turns this one away; and machines made ready on one day have certificates
// that end on one day. Of a ring whose machines all turn each other away no
// move is left: the custodians' words reach nobody, the lease runs out, and
// the model stands. Whoever brings a policy hears of it at that time, with the
// means to make another certificate at hand.
func (p Policy) CheckPresented(certificates ...Presented) error {
	for _, c := range certificates {
		raw, err := os.ReadFile(c.File)
		if err != nil {
			return fmt.Errorf("failover: %s: %w", c.Setting, err)
		}
		if err := p.outlivedBy(raw); err != nil {
			return fmt.Errorf("failover: %s %s: %w", c.Setting, c.File, err)
		}
	}
	return nil
}

// outlivedBy says whether every certificate of a file stands when the policy
// ends.
func (p Policy) outlivedBy(file []byte) error {
	found := false
	for block, rest := pem.Decode(file); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		found = true
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		if c.NotAfter.Before(p.NotAfter) {
			return fmt.Errorf("the certificate of %s ends at %s, and policy serial %d stands until %s: give this machine a certificate that stands as long, or sign the policy for a shorter time",
				c.Subject, c.NotAfter.UTC().Format(time.RFC3339), p.Serial, p.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	if !found {
		return errors.New("no certificate in PEM")
	}
	return nil
}
