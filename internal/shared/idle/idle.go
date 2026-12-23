// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package idle is how long a machine of this system holds a connection
// that carries nothing: as a server, and as the machine that asks one.
//
// A server that lets go of such a connection as its asker writes a
// request on it ends that request with nothing: the asker reads EOF, and
// net/http does not send a POST again once it was written. So the asker
// lets go first. Every server of this system holds an idle connection for
// Server; every transport this system makes holds one for Asker, or holds
// none; and net/http's own transport, which the rest ask with, holds one
// for 90 s. Both are shorter than Server. The doctrine tests hold every
// server and every transport of the product to it (test/doctrine).
package idle

import "time"

// Server is how long a server of this system holds a connection that
// carries nothing: the IdleTimeout of its http.Server. Unset, net/http
// would take the server's ReadTimeout for it, or no limit at all.
const Server = 2 * time.Minute

// Asker is how long a transport this system makes holds a connection
// that carries nothing: the IdleConnTimeout of its http.Transport. Unset,
// it would hold one with no limit.
const Asker = 30 * time.Second
