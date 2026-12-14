// Package peer names the process at the other end of a Unix socket: the
// program asking the agent for a signature.
package peer

import (
	"fmt"
	"net"
)

// Process is a socket's peer.
type Process struct {
	PID    int
	UID    int
	HasUID bool
	Name   string // the command's name, where the system says
}

func (p Process) String() string {
	if p.Name == "" {
		return fmt.Sprintf("pid %d", p.PID)
	}
	return fmt.Sprintf("%s (pid %d)", p.Name, p.PID)
}

// Of is the process at the other end of conn, as the kernel reports it.
func Of(conn *net.UnixConn) (Process, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return Process{}, err
	}
	var pid, uid int
	var hasUID bool
	var perr error
	if err := raw.Control(func(fd uintptr) { pid, uid, hasUID, perr = peerCred(int(fd)) }); err != nil {
		return Process{}, err
	}
	if perr != nil {
		return Process{}, perr
	}
	return Process{PID: pid, UID: uid, HasUID: hasUID, Name: name(pid)}, nil
}
