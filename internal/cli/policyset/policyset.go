package policyset

import (
	"errors"
	"fmt"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/attest"
)

func Load(files []string) ([]*attest.Policy, error) {
	var all []*attest.Policy
	for _, f := range files {
		p, err := attest.LoadPolicy(f)
		if err != nil {
			return nil, err
		}
		all = append(all, p)
	}
	return all, nil
}

func sameImage(a, b *attest.Policy) bool {
	return strings.EqualFold(a.MRTD, b.MRTD) && strings.EqualFold(a.RTMR1, b.RTMR1) && strings.EqualFold(a.RTMR2, b.RTMR2)
}

func Verifier(all []*attest.Policy, vcpus, memoryGiB int) (*attest.TDX, error) {
	var shaped, keep []*attest.Policy
	for _, p := range all {
		if p.Shape != "" {
			shaped = append(shaped, p)
		}
	}
	if vcpus > 0 {
		keep = attest.ResolvePolicies(shaped, vcpus, memoryGiB)
	}
	for _, p := range all {
		if p.Shape != "" {
			continue
		}
		stale := false
		for _, s := range shaped {
			if vcpus > 0 && p.GPUs == 0 && sameImage(p, s) {
				r, err := s.For(vcpus, memoryGiB)
				stale = err != nil || !strings.EqualFold(r.RTMR0, p.RTMR0)
				break
			}
		}
		if !stale {
			keep = append(keep, p)
		}
	}
	if len(keep) == 0 {
		if vcpus > 0 {
			return nil, fmt.Errorf("none of the launch policies you accept is for a TD of %d vCPUs and %d GiB of memory", vcpus, memoryGiB)
		}
		return nil, errors.New("the launch policies you accept are computed from a TD's vCPUs and memory, and none carries measurements of its own: none is for a GPU machine, or for a TD whose vCPUs and memory are not known")
	}
	return &attest.TDX{Policy: keep[0], Also: keep[1:]}, nil
}
