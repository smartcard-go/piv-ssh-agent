package peer

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func peerCred(fd int) (pid, uid int, hasUID bool, err error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, 0, false, err
	}
	return int(cred.Pid), int(cred.Uid), true, nil
}

func name(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
