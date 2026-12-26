// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package veribox

import "net"

// defaultPeerCred returns nil on non-Linux platforms to keep veribox pure Go
// standard library with zero external dependencies. Deployments on macOS/BSD
// requiring kernel UID binding can supply SinkConfig.PeerCredFunc using
// golang.org/x/sys/unix.GetsockoptXucred.
func defaultPeerCred(_ net.Conn) (*PeerCred, error) {
	return nil, nil
}
