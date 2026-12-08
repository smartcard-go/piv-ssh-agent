package peer

import (
	"bytes"

	"golang.org/x/sys/unix"
)

func peerPID(fd int) (int, error) {
	return unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
}

func name(pid int) string {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return ""
	}
	comm, _, _ := bytes.Cut(p.Proc.P_comm[:], []byte{0})
	return string(comm)
}
