//go:build !linux && !darwin

package main

func sessionKey() (string, string) { return "", "" }

func processStamp(pid int) string { return "" }
