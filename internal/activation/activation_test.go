package activation

import "testing"

// A process not started by a service manager has no sockets of its own.
func TestNoneWithoutAServiceManager(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDS", "")
	ls, err := Listeners()
	if err != nil || len(ls) != 0 {
		t.Errorf("Listeners = %v, %v", ls, err)
	}
}
