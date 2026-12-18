package libbox

import (
	"testing"

	"github.com/sagernet/sing-box/daemon"

	"google.golang.org/protobuf/proto"
)

func TestOutboundGroupURLTestProgress(t *testing.T) {
	// Group and node batches may be different. Preserve both across the daemon
	// wire format and the value types used by the Android bindings.
	const groupID int64 = 1<<32 + 1
	wire, err := proto.Marshal(&daemon.Groups{Group: []*daemon.Group{{
		Tag: "all", UrlTestId: groupID, UrlTestRunning: true, UrlTestProgressSupported: true,
		Items: []*daemon.GroupItem{{Tag: "node", UrlTestId: groupID + 1, UrlTestState: 2}},
	}, {Tag: "legacy"}}})
	if err != nil {
		t.Fatal(err)
	}
	var groups daemon.Groups
	if err := proto.Unmarshal(wire, &groups); err != nil {
		t.Fatal(err)
	}
	got := outboundGroupsFromGRPC(&groups)
	if len(got) != 2 || got[0].URLTestID != groupID || !got[0].URLTestRunning || !got[0].URLTestProgressSupported || got[1].URLTestProgressSupported {
		t.Fatalf("unexpected group progress: %+v", got)
	}
	if items := got[0].Items; len(items) != 1 || items[0].URLTestID != groupID+1 || items[0].URLTestState != 2 {
		t.Fatalf("unexpected node progress: %+v", items)
	}
}
