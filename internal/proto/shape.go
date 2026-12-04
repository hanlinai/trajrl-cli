package proto

import (
	"fmt"
	"regexp"
	"strconv"
)

var shapeName = regexp.MustCompile(`^([1-9][0-9]{0,2})c([1-9][0-9]{0,3})g$`)

func ShapeName(vcpus, memoryGiB int) string {
	return fmt.Sprintf("%dc%dg", vcpus, memoryGiB)
}

func ParseShape(name string) (vcpus, memoryGiB int, ok bool) {
	m := shapeName.FindStringSubmatch(name)
	if m == nil {
		return 0, 0, false
	}
	vcpus, _ = strconv.Atoi(m[1])
	memoryGiB, _ = strconv.Atoi(m[2])
	return vcpus, memoryGiB, true
}
