package main

import (
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

func sessionKey() (string, string) {
	sid, err := unix.Getsid(0)
	if err != nil || sid <= 0 {
		return "", ""
	}
	p, err := unix.SysctlKinfoProc("kern.proc.pid", sid)
	if err != nil {
		return "", ""
	}
	return strconv.Itoa(sid), fmt.Sprint(p.Proc.P_starttime.Sec, p.Proc.P_starttime.Usec)
}
