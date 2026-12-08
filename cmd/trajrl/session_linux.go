package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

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
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(f) < 20 {
		return ""
	}
	return strings.TrimSpace(string(boot)) + " " + f[19]
}
