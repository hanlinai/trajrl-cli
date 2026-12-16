package keycmd

import "testing"

func TestElsewhere(t *testing.T) {
	for _, c := range []struct {
		name  string
		isNew bool
		asked Asked
		v     sandboxView
		want  string
	}{
		{name: "new, default size", isNew: true, v: sandboxView{Machine: "m-1", Size: "2c4g"}, want: "m-1"},
		{name: "new --size", isNew: true, asked: Asked{Size: "4c8g"}, v: sandboxView{Machine: "m-1", Size: "4c8g"}, want: "m-1"},
		{name: "new --vcpus --memory", isNew: true, asked: Asked{VCPUs: 2, MemoryGiB: 4, AtLeast: true}, v: sandboxView{Machine: "m-1"}, want: "m-1"},
		{name: "start", v: sandboxView{Machine: "m-1"}},
		{name: "new --offer", isNew: true, asked: Asked{Offer: "m-1:2c4g"}, v: sandboxView{Machine: "m-1"}},
		{name: "new --size of a GPU machine", isNew: true, asked: Asked{Size: "h100x8"}, v: sandboxView{Machine: "m-1"}},
		{name: "new whose platform gave a GPU size", isNew: true, v: sandboxView{Machine: "m-1", Size: "h100x2"}},
		{name: "new with GPUs", isNew: true, v: sandboxView{Machine: "m-1", GPUs: 8}},
		{name: "a platform that names no machine", isNew: true, v: sandboxView{Size: "2c4g"}},
	} {
		if got := elsewhere(c.isNew, c.asked, &c.v); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
