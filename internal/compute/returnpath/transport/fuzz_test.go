// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// What a peer sends reaches the frame reader, the decoder and the handshake
// before anything of the peer is proved. Whatever it sends, nobody but the
// machine the verifier knows gets a session, and nothing is read in a session
// but what its other end wrote.

// said is a connection whose other end has said all it says, and hears nothing.
type said struct {
	io.Reader
	io.Writer
}

// serverSide is a server's side of a handshake, the same each time.
func serverSide(peers peerTEEs, conn io.ReadWriter) HandshakeConfig {
	return HandshakeConfig{
		LocalProvider: tee.ProviderSimulated, PeerProvider: tee.ProviderSimulated, Role: RoleServer, Conn: conn,
		Producer: peers.serverProducer, Verifier: peers.serverVerifier,
		NonceReader:       bytes.NewReader(bytes.Repeat([]byte{0x33}, 1024)),
		DerivationContext: []byte("the fuzz target's own context"),
		Clock:             shared_time.NewFakeClock(time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)),
	}
}

func FuzzServerHandshake(f *testing.F) {
	peers := newPeerTEEs(f)

	// What the machine that the server knows says to it: the same each time,
	// for the engine's workers are processes of their own.
	var heard bytes.Buffer
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := DoHandshake(serverSide(peers, said{io.TeeReader(server, &heard), server}))
		done <- err
	}()
	session, err := DoHandshake(HandshakeConfig{
		LocalProvider: tee.ProviderSimulated, PeerProvider: tee.ProviderSimulated, Role: RoleClient, Conn: client,
		Producer: peers.clientProducer, Verifier: peers.clientVerifier, ProposedChallenge: []byte("a challenge"),
		NonceReader: bytes.NewReader(bytes.Repeat([]byte{0x66}, 1024)),
	})
	require.NoError(f, err)
	require.NoError(f, <-done)
	genuine := heard.Bytes()
	again, err := DoHandshake(serverSide(peers, said{bytes.NewReader(genuine), io.Discard}))
	require.NoError(f, err)
	require.Equal(f, session.Transcript, again.Transcript)

	f.Add(genuine)
	f.Add(genuine[:len(genuine)-1])
	f.Add(genuine[:len(genuine)/2])
	f.Add([]byte{})
	magic := WireMagic()
	f.Add(append(magic[:], 0xff, 0xff, 0xff, 0xff))
	f.Add(append(magic[:], 0x00, 0x00, 0x00, 0x00))
	f.Add(append(magic[:], 0x00, 0x00, 0x00, 0x02, '{', '}'))

	f.Fuzz(func(t *testing.T, in []byte) {
		s, err := DoHandshake(serverSide(peers, said{bytes.NewReader(in), io.Discard}))
		if err != nil {
			require.Nil(t, s)
			return
		}
		require.Equal(t, peers.clientProducer.Measurement(), s.PeerMeasurement)
		require.Equal(t, session.Transcript.ClientNonce, s.Transcript.ClientNonce, "a session of the machine that said this, and no other")
	})
}

func FuzzConn_Read(f *testing.F) {
	key, other := bytes.Repeat([]byte{0x44}, MACSize), bytes.Repeat([]byte{0x55}, MACSize)
	var wire bytes.Buffer
	peer, err := WrapConn(&wire, &SessionState{TxKey: key, RxKey: other})
	require.NoError(f, err)
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	wrote := map[string]bool{}
	for _, body := range []any{NewHeartbeat(now), NewSessionReady(now), NewHeartbeat(now.Add(time.Second))} {
		raw, err := EncodeBody(body)
		require.NoError(f, err)
		wrote[string(raw)] = true
		require.NoError(f, peer.Write(body))
	}
	f.Add(wire.Bytes())
	f.Add(wire.Bytes()[:wire.Len()-1])
	f.Add(wire.Bytes()[wire.Len()/3:])
	var forged bytes.Buffer
	body := []byte(`{"type":"HEARTBEAT"}`)
	_, err = WriteFrame(&forged, append(body, crypto.HMACSHA256(other, body)...))
	require.NoError(f, err)
	f.Add(forged.Bytes())

	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := WrapConn(said{bytes.NewReader(in), io.Discard}, &SessionState{TxKey: other, RxKey: key})
		require.NoError(t, err)
		for {
			kind, body, err := c.Read()
			if err != nil {
				return
			}
			require.True(t, wrote[string(body)], "read what the other end did not write: %q", body)
			require.True(t, IsValidFrameType(kind))
		}
	})
}
