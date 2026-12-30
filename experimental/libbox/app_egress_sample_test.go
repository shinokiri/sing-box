package libbox

import (
	"strings"
	"testing"
)

func TestSampleCodes(t *testing.T) {
	r := [][9]string{{"nxdomain", "nxdomain", "nxdomain", "refuse", "refuse", "refuse", "refuse", "refuse", "refuse"},
		{"fakeip", "fakeip", "resolver", "relay", "relay", "relay", "other", "unavailable", ""}}
	if sampleCodes(r) != "XXXDDDDDDFFPRRRO??" {
		t.Fatal("ambiguous result")
	}
	for _, s := range []*CommandServer{nil, {}} {
		for _, v := range []string{"", "ok.example", strings.Repeat("x.example,", 33)} {
			if s.LiveEgressSamples("", "sample.app", 12000, v) != "" {
				t.Fatal("stopped service")
			}
		}
	}
}
