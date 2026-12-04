package policyset

import (
	"errors"
	"fmt"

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

func Verifier(all []*attest.Policy, vcpus, memoryGiB int) (*attest.TDX, error) {
	var keep []*attest.Policy
	if vcpus > 0 {
		keep = attest.ResolvePolicies(all, vcpus, memoryGiB)
	} else {
		for _, p := range all {
			if p.Shape == "" {
				keep = append(keep, p)
			}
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
