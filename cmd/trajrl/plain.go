package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hanlinai/trajrl-cli/internal/proto"
	"github.com/hanlinai/trajrl-cli/internal/sbxapi"
)

type platformView struct {
	Name         string `json:"name"`
	ID           string `json:"id"`
	State        string `json:"state"`
	Size         string `json:"size"`
	Confidential *bool  `json:"confidential"`
}

func (v platformView) plain() (bool, error) {
	if v.Confidential == nil || *v.Confidential {
		return false, nil
	}
	if proto.SizeGPUs(v.Size) == 0 {
		return false, fmt.Errorf("the platform says %s is not confidential, but its size %q is no GPU size: it is taken as confidential, and its host key must be verified (%s verify %s)", v.Name, v.Size, prog, v.Name)
	}
	st, err := ownerState()
	if err != nil {
		return false, err
	}
	r := st.Get(v.ID)
	if r == nil {
		r = st.ByName(v.Name)
	}
	if r != nil {
		return false, fmt.Errorf("the platform says %s is not confidential, but this machine unlocked %s (%s) as a confidential sandbox: it is taken as confidential, and its host key must be verified (%s verify %s)", v.Name, r.Name, r.ID, prog, v.Name)
	}
	return true, nil
}

func showView(c *config, name string) (platformView, error) {
	out, err := entryOutput(c, "show", name, "--json")
	if err != nil {
		return platformView{}, err
	}
	var v platformView
	if err := json.Unmarshal(out, &v); err != nil {
		return platformView{}, err
	}
	v.Name = name
	return v, nil
}
func notConfidentialSandbox(c *config) func(name string) bool {
	return func(name string) bool {
		v, err := showView(c, name)
		if err != nil {
			return false
		}
		plain, _ := v.plain()
		return plain
	}
}
func plainKnownHosts(id string) (string, error) {
	if !proto.ValidSandboxID(id) {
		return "", os.ErrInvalid
	}
	dir := filepath.Join(filepath.Dir(sbxapi.DefaultPinFile()), "gpu_known_hosts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, id), nil
}
