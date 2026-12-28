//go:build windows || darwin

package passsource

var hasKeychain = func() bool { return true }
