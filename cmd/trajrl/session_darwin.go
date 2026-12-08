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
	stamp := processStamp(sid)
	if stamp == "" {
		return "", ""
	}
	return strconv.Itoa(sid), stamp
}

func processStamp(pid int) string {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return ""
	}
	return fmt.Sprint(p.Proc.P_starttime.Sec, p.Proc.P_starttime.Usec)
}
