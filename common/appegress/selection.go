package appegress

import (
	"encoding/json"
	"os"
	"unicode/utf8"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// Selection is the entire v2 preference record. DNS servers, address rules and
// domain lists always come from the effective profile. A tag is for display
// only: eligibility follows the actual relay address and port, not its name.
type Selection struct {
	Schema   int      `json:"schema"`
	Group    string   `json:"group"`
	Packages []string `json:"packages"`
	UIDs     []int32  `json:"uids"`
	Relays   []string `json:"snell_pins"`
}

func (p *Policy) selection() Selection {
	if p == nil {
		return Selection{Schema: 2, Group: "App protection", Packages: []string{}, UIDs: []int32{}, Relays: []string{}}
	}
	return Selection{2, p.Group, p.Packages, p.UIDs, p.Relays}
}
func (s Selection) policy() *Policy {
	return &Policy{Schema: s.Schema, Group: s.Group, Packages: s.Packages, UIDs: s.UIDs, Relays: s.Relays}
}
func parseSelection(data []byte) (*Policy, error) {
	if len(data) == 0 || len(data) > maxBytes || !utf8.Valid(data) || exactObject(data, "|schema|group|packages|uids|snell_pins|", false) != nil {
		return nil, invalid
	}
	var s Selection
	if json.Unmarshal(data, &s) != nil || s.Schema != 2 || len(s.UIDs) == 0 || len(s.UIDs) > len(s.Packages) {
		return nil, invalid
	}
	p := s.policy()
	_, err := p.scope()
	if err != nil {
		return nil, err
	}
	return p, nil
}

// SelectionJSON returns the previous choices even after an explicit disable.
// A malformed record is never treated as a deliberate opt-out.
func (s Store) SelectionJSON() (string, error) {
	storeMu.Lock()
	defer storeMu.Unlock()
	p, _, err := s.readLocked(true)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(p.selection())
	return string(data), err
}

// Initialize a new installation once. A damaged or incomplete directory
// remains locked until repaired through the app settings.
func (s Store) Initialize() {
	if !s.valid() {
		return
	}
	if _, err := os.Lstat(string(s)); os.IsNotExist(err) {
		_ = s.SelectOrdinary()
	}
}
func (s Store) Pause() error {
	storeMu.Lock()
	defer storeMu.Unlock()
	p, _, err := s.readLocked(false)
	if err != nil || p == nil {
		return unavailable
	}
	return s.commit("mode", []byte(paused))
}

func isDefaultDNS(d *option.DNSOptions, tag string) bool {
	if d == nil || len(d.Servers) == 0 {
		return false
	}
	if d.Final != "" {
		return tag == d.Final
	}
	return tag == d.Servers[0].Tag
}

type Candidate struct {
	Label string `json:"label"`
	Pin   string `json:"pin"`
}

// Expose safe labels and stable identities, never connection credentials.
func Choices(o *option.Options) (string, error) {
	candidates := make([]Candidate, 0)
	seen := make(map[string]bool)
	for _, out := range o.Outbounds {
		x, ok := out.Options.(*option.SnellOutboundOptions)
		if !ok || x == nil || out.Type != C.TypeSnell || out.Tag == "" || x.Detour.Tag != "" || len(x.Detour.Parameters) != 0 || x.Version != 6 {
			continue
		}
		key := pin(x.Server, x.ServerPort)
		if key == "" {
			continue
		}
		if seen[key] {
			return "", conflict
		}
		seen[key] = true
		candidates = append(candidates, Candidate{out.Tag, key})
	}
	raw, err := json.Marshal(candidates)
	return string(raw), err
}

// Validate the selected options against the same parser used at service start.
// It is safe to retain an absent endpoint if at least one other one is usable.
func CheckSelection(o *option.Options, data []byte) error {
	p, err := parseSelection(data)
	if err != nil {
		return err
	}
	if err = p.install(o); err != nil {
		return err
	}
	if !o.Route.AppGuard.Ready {
		return unavailable
	}
	return nil
}
