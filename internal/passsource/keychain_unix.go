//go:build !windows && !darwin

package passsource

import (
	"fmt"
	"os"
	"slices"

	"github.com/godbus/dbus/v5"
)

// hasKeychain asks the session bus, if there is one, for a Secret Service; it
// starts no bus and unlocks nothing.
var hasKeychain = func() bool {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		if _, err := os.Stat(fmt.Sprintf("/run/user/%d/bus", os.Getuid())); err != nil {
			return false
		}
	}
	c, err := dbus.ConnectSessionBus()
	if err != nil {
		return false
	}
	defer c.Close()
	for _, m := range []string{"ListNames", "ListActivatableNames"} {
		var names []string
		if c.BusObject().Call("org.freedesktop.DBus."+m, 0).Store(&names) == nil && slices.Contains(names, "org.freedesktop.secrets") {
			return true
		}
	}
	return false
}
