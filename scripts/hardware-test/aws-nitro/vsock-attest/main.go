// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command vsock-attest runs in an AWS Nitro enclave and sends the enclave's
// attestation document to the instance that holds it. An enclave in
// production mode has no console to print the document on.
//
// It reads /etc/vault-genome/report-data.bin, the 64-byte SHA-512 of the
// build manifest, which the image carries. It asks the NSM (/dev/nsm) for a
// document with those bytes as user_data. Then it connects to the instance
// (vsock CID 3, port VSOCK_PORT or 5005), sends a 4-byte big-endian length
// and the document, and exits. scripts/vsock-receive.py is the other end.
//
// Without --debug-mode the document's PCR0, PCR1 and PCR2 are not zero, and
// PCR0 is the one that nitro-cli describe-eif reads from the image.
//
// scripts/02d-build-enclave-image-prod.sh builds it and puts it into the
// image.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/hf/nsm"
	nsmreq "github.com/hf/nsm/request"
	"github.com/mdlayher/vsock"
)

const (
	parentCID            uint32 = 3                                   // vsock CID for the parent EC2 host
	defaultPort          uint32 = 5005                                // arbitrary application port
	reportDataPath       string = "/etc/vault-genome/report-data.bin" // baked into .eif at build time
	connectRetryInterval        = 1 * time.Second
	connectMaxAttempts          = 30
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("[vsock-attest] ")

	// VSOCK_PORT names another port.
	port := defaultPort
	if v := os.Getenv("VSOCK_PORT"); v != "" {
		if p, err := strconv.ParseUint(v, 10, 32); err == nil {
			port = uint32(p)
		}
	}

	log.Printf("starting; reading %s", reportDataPath)
	reportData, err := os.ReadFile(reportDataPath)
	if err != nil {
		log.Fatalf("read report-data: %v", err)
	}
	if len(reportData) != 64 {
		log.Fatalf("report-data must be exactly 64 bytes (got %d)", len(reportData))
	}
	log.Printf("report-data: %d bytes (sha-512 of workload manifest)", len(reportData))

	log.Println("opening NSM session against /dev/nsm")
	s, err := nsm.OpenDefaultSession()
	if err != nil {
		log.Fatalf("nsm.OpenDefaultSession: %v", err)
	}
	defer s.Close()

	log.Println("requesting attestation")
	res, err := s.Send(&nsmreq.Attestation{UserData: reportData})
	if err != nil {
		log.Fatalf("attestation request: %v", err)
	}
	if res.Error != "" {
		log.Fatalf("attestation error: %s", res.Error)
	}
	if res.Attestation == nil || len(res.Attestation.Document) == 0 {
		log.Fatalf("attestation: empty response")
	}
	doc := res.Attestation.Document
	log.Printf("attestation document: %d bytes", len(doc))

	log.Printf("connecting to parent at CID=%d port=%d", parentCID, port)
	conn, err := dialWithRetry(parentCID, port, connectMaxAttempts, connectRetryInterval)
	if err != nil {
		log.Fatalf("vsock.Dial: %v", err)
	}
	defer conn.Close()

	// The length first, 4 bytes big-endian, then the document.
	var lenbuf [4]byte
	binary.BigEndian.PutUint32(lenbuf[:], uint32(len(doc)))
	if _, err := conn.Write(lenbuf[:]); err != nil {
		log.Fatalf("write length: %v", err)
	}
	if _, err := conn.Write(doc); err != nil {
		log.Fatalf("write document: %v", err)
	}
	log.Printf("attestation sent (%d bytes); closing connection", len(doc)+4)
	if err := conn.Close(); err != nil {
		log.Printf("close (non-fatal): %v", err)
	}

	// The enclave ends with this program. The instance gets time to read the
	// last bytes before that.
	time.Sleep(500 * time.Millisecond)
	log.Println("done")
}

// dialWithRetry opens a vsock connection and tries again if nobody listens
// yet. The instance starts its listener before the enclave, so the first
// attempt usually succeeds.
func dialWithRetry(cid, port uint32, attempts int, interval time.Duration) (*vsock.Conn, error) {
	var lastErr error
	for i := 1; i <= attempts; i++ {
		conn, err := vsock.Dial(cid, port, nil)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		log.Printf("vsock.Dial attempt %d/%d failed: %v", i, attempts, err)
		time.Sleep(interval)
	}
	return nil, fmt.Errorf("vsock.Dial: gave up after %d attempts: %w", attempts, errors.Join(lastErr))
}
