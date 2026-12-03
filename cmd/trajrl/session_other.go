//go:build !linux && !darwin

package main

func sessionKey() (string, string) { return "", "" }
