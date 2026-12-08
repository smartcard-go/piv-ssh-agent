package activation

import "net"

// listenDescriptorsStart is systemd's first passed descriptor, SD_LISTEN_FDS_START.
const listenDescriptorsStart = 3

func listeners() ([]net.Listener, error) { return systemd(listenDescriptorsStart) }
