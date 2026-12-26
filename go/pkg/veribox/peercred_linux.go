// SPDX-License-Identifier: Apache-2.0
//go:build linux

package veribox

import (
	"fmt"
	"net"
	"syscall"
)

// defaultPeerCred reads kernel-verified peer credentials on Linux via SO_PEERCRED
// using only Go's standard library syscall package.
func defaultPeerCred(conn net.Conn) (*PeerCred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, nil
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *PeerCred
	var sockErr error
	if ctrlErr := rc.Control(func(fd uintptr) {
		ucred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			sockErr = err
			return
		}
		pid := int64(ucred.Pid)
		cred = &PeerCred{
			UID: int64(ucred.Uid),
			GID: int64(ucred.Gid),
			PID: &pid,
		}
	}); ctrlErr != nil {
		return nil, ctrlErr
	}
	if sockErr != nil {
		return nil, fmt.Errorf("SO_PEERCRED failed: %w", sockErr)
	}
	return cred, nil
}
