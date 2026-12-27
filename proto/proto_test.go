package proto_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/hnasheralneam/chaski-relay/proto"
	"github.com/hnasheralneam/chaski-relay/proto/fixtures"
)

var frameTypes = []string{
	proto.FrameHello,
	proto.FrameChallenge,
	proto.FrameAuth,
	proto.FrameReady,
	proto.FrameMessageSend,
	proto.FrameMessageNew,
	proto.FrameTyping,
	proto.FramePresenceUpdate,
	proto.FrameChannelRead,
	proto.FrameChannelNew,
	proto.FrameChannelsSync,
	proto.FrameChannelCreate,
	proto.FrameDMOpen,
	proto.FrameMemberNew,
	proto.FrameMemberRemoved,
	proto.FrameServerUpdate,
	proto.FrameError,
}

var errorCodes = []string{
	proto.CodeBadHello,
	proto.CodeBadKey,
	proto.CodeBadName,
	proto.CodeBadAuth,
	proto.CodeInvalidSignature,
	proto.CodeUnauthorized,
	proto.CodeRateLimited,
	proto.CodeBadBody,
	proto.CodeBadAttachment,
	proto.CodeForbidden,
	proto.CodeStoreError,
	proto.CodeBadChannel,
	proto.CodeBadDM,
	proto.CodeRevoked,
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := fs.ReadFile(fixtures.FS, name)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

func assertJSONEqual(t *testing.T, got, want []byte) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("decode got JSON: %v\n%s", err, got)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("decode fixture JSON: %v\n%s", err, want)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("JSON changed after round trip\n got: %s\nwant: %s", got, want)
	}
}

func TestFrameFixturesRoundTrip(t *testing.T) {
	files, err := fs.Glob(fixtures.FS, "testdata/frames/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no frame fixtures")
	}
	covered := make(map[string]bool)
	for _, name := range files {
		name := name
		t.Run(strings.TrimSuffix(strings.TrimPrefix(name, "testdata/frames/"), ".json"), func(t *testing.T) {
			want := readFixture(t, name)
			var frame proto.Frame
			if err := json.Unmarshal(want, &frame); err != nil {
				t.Fatalf("decode frame: %v", err)
			}
			covered[frame.Type] = true
			got, err := json.Marshal(frame)
			if err != nil {
				t.Fatalf("encode frame: %v", err)
			}
			assertJSONEqual(t, got, want)
		})
	}
	for _, frameType := range frameTypes {
		if !covered[frameType] {
			t.Errorf("frame type %q has no canonical fixture", frameType)
		}
	}
}

func TestPresenceSendsExplicitFalse(t *testing.T) {
	data := readFixture(t, "testdata/frames/presence_update_offline.json")
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	online, ok := raw["online"]
	if !ok || string(online) != "false" {
		t.Fatalf("presence offline must carry explicit false, got %s", data)
	}
}

func TestOmittedOptionalBooleans(t *testing.T) {
	data := readFixture(t, "testdata/frames/typing_server.json")
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["active"]; ok {
		t.Error("typing fixture has omitted-false field active")
	}
	ready := readFixture(t, "testdata/frames/ready.json")
	for _, field := range []string{`"online":false`, `"verified":false`} {
		if bytes.Contains(ready, []byte(field)) {
			t.Errorf("ready fixture contains omitted-false field %s", field)
		}
	}
}

func TestUnknownFieldsAreIgnored(t *testing.T) {
	want := readFixture(t, "testdata/edge/unknown_fields.json")
	var frame proto.Frame
	if err := json.Unmarshal(want, &frame); err != nil {
		t.Fatalf("decode frame with unknown field: %v", err)
	}
	if frame.Type != proto.FramePresenceUpdate || frame.MemberID != "bob" || frame.Online == nil || !*frame.Online {
		t.Fatalf("unexpected decoded frame: %+v", frame)
	}
	got, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(got, []byte("future_field")) {
		t.Fatalf("unknown field survived round trip: %s", got)
	}
}

func TestUnknownFrameTypeIsPreserved(t *testing.T) {
	want := readFixture(t, "testdata/edge/unknown_frame.json")
	var frame proto.Frame
	if err := json.Unmarshal(want, &frame); err != nil {
		t.Fatalf("decode unknown frame: %v", err)
	}
	if frame.Type != "future.frame" {
		t.Fatalf("type = %q, want future.frame", frame.Type)
	}
	got, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, got, []byte(`{"type":"future.frame","channel_id":"general"}`))
}

func TestVersionMismatchIsVisibleToTheReceiver(t *testing.T) {
	want := readFixture(t, "testdata/edge/version_mismatch.json")
	var frame proto.Frame
	if err := json.Unmarshal(want, &frame); err != nil {
		t.Fatal(err)
	}
	if frame.Type != proto.FrameHello || frame.Protocol != 2 {
		t.Fatalf("got type=%q protocol=%d, want hello/2", frame.Type, frame.Protocol)
	}
}

func TestContractDocumentCoversVocabulary(t *testing.T) {
	doc, err := os.ReadFile("PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(append([]string{}, frameTypes...), errorCodes...) {
		if !bytes.Contains(doc, []byte("`"+name+"`")) {
			t.Errorf("PROTOCOL.md does not mention `%s`", name)
		}
	}
}
