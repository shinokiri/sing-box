package libbox

import "strings"

// LiveEgressSamples is a read-only, bounded diagnostic for the current service.
// It returns nine symbols for each input name. It never exposes a rule, relay,
// address or destination and never opens a connection.
func (s *CommandServer) LiveEgressSamples(digest, pkg string, uid int32, hosts string) string {
	if s == nil || s.StartedService == nil || !useAppEgressStore || len(hosts) == 0 || len(hosts) > 4096 || strings.Count(hosts, ",") >= 32 {
		return ""
	}
	names := strings.Split(hosts, ",")
	rows := s.StartedService.ReadEgressSamples(digest, pkg, uid, names)
	if len(rows) != len(names) {
		return ""
	}
	return sampleCodes(rows)
}

func sampleCodes(rows [][9]string) string {
	var out strings.Builder
	out.Grow(len(rows) * 9)
	for _, row := range rows {
		for _, v := range row {
			switch v {
			case "nxdomain":
				out.WriteByte('X')
			case "refuse":
				out.WriteByte('D')
			case "fakeip":
				out.WriteByte('F')
			case "resolver":
				out.WriteByte('P')
			case "relay":
				out.WriteByte('R')
			case "other":
				out.WriteByte('O')
			default:
				out.WriteByte('?')
			}
		}
	}
	return out.String()
}
