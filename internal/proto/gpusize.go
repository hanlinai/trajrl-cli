package proto

import (
	"regexp"
	"strconv"
)

var gpuSizeName = regexp.MustCompile(`^([a-z][a-z0-9-]*)x([1-9][0-9]{0,2})$`)

func SizeGPUs(size string) int {
	m := gpuSizeName.FindStringSubmatch(size)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[2])
	return n
}

func SizeModel(size string) string {
	m := gpuSizeName.FindStringSubmatch(size)
	if m == nil {
		return ""
	}
	return m[1]
}
