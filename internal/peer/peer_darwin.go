package peer

import (
	"bytes"

	"golang.org/x/sys/unix"
)

func peerCred(fd int) (pid, uid int, hasUID bool, err error) {
	pid, err = unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, 0, false, err
	}
	xu, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return pid, 0, false, nil
	}
	return pid, int(xu.Uid), true, nil
}

func name(pid int) string {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return ""
	}
	comm, _, _ := bytes.Cut(p.Proc.P_comm[:], []byte{0})
	return string(comm)
}
