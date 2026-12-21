package attest

import (
	"crypto/sha512"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

//go:embed shape
var shapeFiles embed.FS

type shapeEnv struct {
	hobBase, hobSize     uint64
	tempMem              [][2]uint64
	windowMin, windowLen int
	windowMax            uint64
}

var shapeEnvs = map[string]shapeEnv{
	"rev17": {
		hobBase:   0x809000,
		hobSize:   0x2000,
		tempMem:   [][2]uint64{{0x800000, 0x6000}, {0x80b000, 0x2000}, {0x810000, 0x10000}},
		windowMin: 495,
		windowLen: 519,
		windowMax: 0x7fffffeeffff,
	},
}

const (
	shapeRAM32End   = 0xc0000000
	shapeRAM64Start = 0x100000000
)

var acpiTableHOB = []byte{0x70, 0x58, 0x0c, 0x6a, 0xed, 0xd4, 0xf4, 0x44, 0xa1, 0x35, 0xdd, 0x23, 0x8b, 0x6f, 0x0c, 0x8d}

func amlPkgLength(n int) []byte {
	ll := 4
	switch {
	case n < 1<<6-1:
		ll = 1
	case n < 1<<12-2:
		ll = 2
	case n < 1<<20-3:
		ll = 3
	}
	n += ll
	if ll == 1 {
		return []byte{byte(n)}
	}
	out := []byte{byte(ll-1)<<6 | byte(n&0xf), byte(n >> 4)}
	if ll >= 3 {
		out = append(out, byte(n>>12))
	}
	if ll == 4 {
		out = append(out, byte(n>>20))
	}
	return out
}

func amlInteger(v uint64) []byte {
	switch {
	case v == 0:
		return []byte{0x00}
	case v == 1:
		return []byte{0x01}
	case v <= 0xff:
		return []byte{0x0a, byte(v)}
	case v <= 0xffff:
		return binary.LittleEndian.AppendUint16([]byte{0x0b}, uint16(v))
	case v <= 0xffffffff:
		return binary.LittleEndian.AppendUint32([]byte{0x0c}, uint32(v))
	}
	return binary.LittleEndian.AppendUint64([]byte{0x0e}, v)
}

func amlPath(name string) []byte {
	parts := strings.Split(name, ".")
	var out []byte
	switch len(parts) {
	case 1:
	case 2:
		out = append(out, 0x2e)
	default:
		out = append(out, 0x2f, byte(len(parts)))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func amlJoin(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func amlName(name string, inner []byte) []byte {
	return amlJoin([]byte{0x08}, amlPath(name), inner)
}

func amlString(s string) []byte {
	return amlJoin([]byte{0x0d}, []byte(s), []byte{0})
}

func amlEISA(s string) []byte {
	var hexPart uint32
	fmt.Sscanf(s[3:], "%x", &hexPart)
	v := uint32(s[0]-0x40)<<26 | uint32(s[1]-0x40)<<21 | uint32(s[2]-0x40)<<16 | hexPart
	return amlInteger(uint64(v>>24 | v>>8&0xff00 | v<<8&0xff0000 | v<<24))
}

func amlDevice(name string, children ...[]byte) []byte {
	body := amlJoin(append([][]byte{amlPath(name)}, children...)...)
	return amlJoin([]byte{0x5b, 0x82}, amlPkgLength(len(body)), body)
}

func amlMethod(name string, args int, serialized bool, children ...[]byte) []byte {
	flags := byte(args & 7)
	if serialized {
		flags |= 1 << 3
	}
	body := amlJoin(append([][]byte{amlPath(name), {flags}}, children...)...)
	return amlJoin([]byte{0x14}, amlPkgLength(len(body)), body)
}

func amlReturn(inner []byte) []byte {
	return amlJoin([]byte{0xa4}, inner)
}

func amlBuffer(data []byte) []byte {
	body := amlJoin(amlInteger(uint64(len(data))), data)
	return amlJoin([]byte{0x11}, amlPkgLength(len(body)), body)
}

func x2apicEntry(cpu, flags uint32) []byte {
	b := []byte{9, 16, 0, 0}
	b = binary.LittleEndian.AppendUint32(b, cpu)
	b = binary.LittleEndian.AppendUint32(b, flags)
	return binary.LittleEndian.AppendUint32(b, cpu)
}

func cpusDevice(vcpus int) []byte {
	children := [][]byte{
		amlName("_HID", amlString("ACPI0010")),
		amlName("_CID", amlEISA("PNP0A05")),
		amlMethod("CSCN", 0, true),
	}
	for i := 0; i < vcpus; i++ {
		children = append(children, amlDevice(fmt.Sprintf("C%03X", i),
			amlName("_HID", amlString("ACPI0007")),
			amlName("_UID", amlInteger(uint64(i))),
			amlMethod("_STA", 0, false, amlReturn(amlInteger(0xf))),
			amlMethod("_PXM", 0, false, amlReturn(amlInteger(0))),
			amlName("_MAT", amlBuffer(x2apicEntry(uint32(i), 1))),
		))
	}
	return amlDevice("_SB_.CPUS", children...)
}

func acpiTable(signature string, revision byte, oemTable string, body []byte) []byte {
	t := []byte(signature)
	t = binary.LittleEndian.AppendUint32(t, uint32(36+len(body)))
	t = append(t, revision, 0)
	t = append(t, "CLOUDH"...)
	t = append(t, oemTable...)
	t = binary.LittleEndian.AppendUint32(t, 1)
	t = append(t, "RVAT"...)
	t = append(t, 0, 0, 0, 1)
	t = append(t, body...)
	var sum byte
	for _, b := range t {
		sum += b
	}
	t[9] = -sum
	return t
}

func shapeMADT(vcpus int) []byte {
	body := binary.LittleEndian.AppendUint32(nil, 0xfee00000)
	body = binary.LittleEndian.AppendUint32(body, 0)
	for i := 0; i < vcpus; i++ {
		body = append(body, x2apicEntry(uint32(i), 3)...)
	}
	body = append(body, 1, 12, 0, 0)
	body = binary.LittleEndian.AppendUint32(body, 0xfec00000)
	body = binary.LittleEndian.AppendUint32(body, 0)
	body = append(body, 2, 10, 0, 4, 4, 0, 0, 0, 0, 0)
	return acpiTable("APIC", 5, "CHMADT  ", body)
}

func shapeRegions(memoryGiB int) [][2]uint64 {
	size := uint64(memoryGiB) << 30
	if size <= shapeRAM32End {
		return [][2]uint64{{0, size}}
	}
	return [][2]uint64{{0, shapeRAM32End}, {shapeRAM64Start, size - shapeRAM32End}}
}

type hobResource struct {
	start, size uint64
	ram         bool
}

func shapeResources(e shapeEnv, memoryGiB int) []hobResource {
	secs := append([][2]uint64(nil), e.tempMem...)
	sort.Slice(secs, func(i, j int) bool { return secs[i][0] > secs[j][0] })
	pop := func() *[2]uint64 {
		if len(secs) == 0 {
			return nil
		}
		s := secs[len(secs)-1]
		secs = secs[:len(secs)-1]
		return &s
	}
	var out []hobResource
	cur := pop()
	var next uint64
	for _, r := range shapeRegions(memoryGiB) {
		start, end := r[0], r[0]+r[1]-1
		if start > next {
			next = start
		}
		for {
			var x hobResource
			switch {
			case cur != nil && cur[0] <= next:
				x = hobResource{cur[0], cur[1], false}
			case cur != nil:
				x = hobResource{next, min(cur[0]-1, end) - next + 1, true}
			default:
				x = hobResource{next, end - next + 1, true}
			}
			out = append(out, x)
			if !x.ram {
				cur = pop()
			}
			next = x.start + x.size
			if start > next {
				next = start
			}
			if next > end {
				break
			}
		}
	}
	for ; cur != nil; cur = pop() {
		out = append(out, hobResource{cur[0], cur[1], false})
	}
	return out
}

func shapeFile(env, name string) ([]byte, error) {
	return shapeFiles.ReadFile("shape/" + env + "/" + name)
}

func shapeHOB(env string, vcpus, memoryGiB int) ([]byte, error) {
	e, ok := shapeEnvs[env]
	if !ok {
		return nil, fmt.Errorf("no launch environment %q", env)
	}
	if vcpus < 1 || memoryGiB < 1 {
		return nil, fmt.Errorf("a TD has at least 1 vCPU and 1 GiB of memory, not %d and %d", vcpus, memoryGiB)
	}
	if uint64(memoryGiB) > e.windowMax>>30 {
		return nil, fmt.Errorf("%d GiB of memory leaves no room for devices in the TD's address space", memoryGiB)
	}
	if uint64(vcpus) > e.hobSize/8 {
		return nil, fmt.Errorf("%d vCPUs do not fit in the firmware's TD HOB section of %d bytes", vcpus, e.hobSize)
	}
	var files [4][]byte
	for i, name := range []string{"dsdt-head.bin", "dsdt-tail.bin", "facp.bin", "mcfg.bin"} {
		b, err := shapeFile(env, name)
		if err != nil {
			return nil, err
		}
		files[i] = b
	}
	head := append([]byte(nil), files[0]...)
	low := uint64(shapeRAM64Start)
	if size := uint64(memoryGiB) << 30; size > shapeRAM32End {
		low += size - shapeRAM32End
	}
	if low > e.windowMax {
		return nil, fmt.Errorf("%d GiB of memory leaves no room for devices in the TD's address space", memoryGiB)
	}
	binary.LittleEndian.PutUint64(head[e.windowMin-36:], low)
	binary.LittleEndian.PutUint64(head[e.windowLen-36:], e.windowMax-low+1)
	dsdt := acpiTable("DSDT", 6, "CHDSDT  ", amlJoin(head, cpusDevice(vcpus), files[1]))

	var body []byte
	for _, r := range shapeResources(e, memoryGiB) {
		typ := uint32(0)
		if r.ram {
			typ = 7
		}
		body = append(body, 3, 0, 48, 0, 0, 0, 0, 0)
		body = append(body, make([]byte, 16)...)
		body = binary.LittleEndian.AppendUint32(body, typ)
		body = binary.LittleEndian.AppendUint32(body, 7)
		body = binary.LittleEndian.AppendUint64(body, r.start)
		body = binary.LittleEndian.AppendUint64(body, r.size)
	}
	for _, t := range [][]byte{dsdt, files[2], shapeMADT(vcpus), files[3]} {
		pad := (8 - len(t)%8) % 8
		body = append(body, 4, 0)
		body = binary.LittleEndian.AppendUint16(body, uint16(24+len(t)+pad))
		body = append(body, 0, 0, 0, 0)
		body = append(body, acpiTableHOB...)
		body = append(body, t...)
		body = append(body, make([]byte, pad)...)
	}
	total := uint64(56 + len(body) + 8)
	if total > e.hobSize {
		return nil, fmt.Errorf("%d vCPUs do not fit: their ACPI tables make a TD HOB of %d bytes and the firmware's section for it holds %d", vcpus, total, e.hobSize)
	}
	hob := []byte{1, 0, 56, 0, 0, 0, 0, 0}
	hob = binary.LittleEndian.AppendUint32(hob, 9)
	hob = append(hob, make([]byte, 4+32)...)
	hob = binary.LittleEndian.AppendUint64(hob, e.hobBase+total)
	return append(hob, body...), nil
}

func ShapeRTMR0(env string, vcpus, memoryGiB int) ([]byte, error) {
	hob, err := shapeHOB(env, vcpus, memoryGiB)
	if err != nil {
		return nil, err
	}
	list, err := shapeFile(env, "rtmr0-events.txt")
	if err != nil {
		return nil, err
	}
	first := sha512.Sum384(hob)
	events := [][]byte{first[:]}
	for _, line := range strings.Fields(string(list)) {
		d, err := hex.DecodeString(line)
		if err != nil || len(d) != 48 {
			return nil, fmt.Errorf("launch environment %s: an RTMR0 event is not 48 hex bytes", env)
		}
		events = append(events, d)
	}
	mr := make([]byte, 48)
	for _, d := range events {
		next := sha512.Sum384(append(mr, d...))
		mr = next[:]
	}
	return mr, nil
}

var (
	shapesKnown  sync.Map
	shapesCached atomic.Int64
)

const shapesCacheMax = 4096

func ShapeKnown(vcpus, memoryGiB int) bool {
	k := [2]int{vcpus, memoryGiB}
	if v, ok := shapesKnown.Load(k); ok {
		return v.(bool)
	}
	known := shapeFits(vcpus, memoryGiB)
	if shapesCached.Load() < shapesCacheMax {
		if _, had := shapesKnown.LoadOrStore(k, known); !had {
			shapesCached.Add(1)
		}
	}
	return known
}

func shapeFits(vcpus, memoryGiB int) bool {
	for env := range shapeEnvs {
		if _, err := shapeHOB(env, vcpus, memoryGiB); err == nil {
			return true
		}
	}
	return false
}

func ShapeMaxVCPUs(env string) int {
	n := 0
	for {
		if _, err := shapeHOB(env, n+1, 4); err != nil {
			return n
		}
		n++
	}
}

func (p *Policy) For(vcpus, memoryGiB int) (*Policy, error) {
	if p.Shape == "" {
		return p, nil
	}
	if p.RTMR0 != "" {
		return nil, errors.New("policy shape and rtmr0 exclude each other: RTMR0 of a shape policy is computed from the TD's vCPUs and memory")
	}
	mr, err := ShapeRTMR0(p.Shape, vcpus, memoryGiB)
	if err != nil {
		return nil, err
	}
	c := *p
	c.RTMR0, c.Shape = hex.EncodeToString(mr), ""
	return &c, nil
}

func ResolvePolicies(all []*Policy, vcpus, memoryGiB int) []*Policy {
	var out []*Policy
	for _, p := range all {
		if p == nil {
			continue
		}
		if p.Shape == "" && p.GPUs == 0 && !shapeComputes(p.RTMR0, vcpus, memoryGiB) {
			continue
		}
		if r, err := p.For(vcpus, memoryGiB); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func shapeComputes(rtmr0 string, vcpus, memoryGiB int) bool {
	for env := range shapeEnvs {
		if mr, err := ShapeRTMR0(env, vcpus, memoryGiB); err == nil && strings.EqualFold(hex.EncodeToString(mr), rtmr0) {
			return true
		}
	}
	return false
}
