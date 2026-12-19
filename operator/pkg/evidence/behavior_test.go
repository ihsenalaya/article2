package evidence

import (
	"encoding/json"
	"strings"
	"testing"

	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
)

func TestBehaviorCounterWireCompatibility(t *testing.T) {
	old := BehaviorCounters{ExecAllowed: 1, FileOpenAllowed: 2, ConnectAllowed: 3, DeviceAccessAllowed: 4}
	encoded, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	const legacy = `{"exec_allowed":1,"exec_denied":0,"file_open_allowed":2,"file_open_denied":0,"connect_allowed":3,"connect_denied":0,"device_access_allowed":4,"device_access_denied":0}`
	if string(encoded) != legacy {
		t.Fatalf("zero extensions changed legacy evidence bytes: %s", encoded)
	}

	var report api.RuntimePlacementEvidence
	const status = `{"sendmsgAllowed":11,"sendmsgDenied":12,"socketCreateDenied":13,"bindMountDenied":14}`
	if err := json.Unmarshal([]byte(status), &report.Status.Behavior); err != nil {
		t.Fatal(err)
	}
	payload := PayloadFromObject(&report)
	encoded, err = json.Marshal(payload.Behavior)
	if err != nil {
		t.Fatal(err)
	}
	const ext = `"sendmsg_allowed":11,"sendmsg_denied":12,"socket_create_denied":13,"bind_mount_denied":14}`
	if !strings.HasSuffix(string(encoded), ext) {
		t.Fatalf("unexpected signed counter fields %s", encoded)
	}
	if got, err := json.Marshal(api.ObservedBehaviorCounters(payload.Behavior)); err != nil || string(got) != status {
		t.Fatalf("API projection changed values: %s (%v)", got, err)
	}
}

func TestBehaviorCounterBounds(t *testing.T) {
	p := Payload{TrustBinding: strings.Repeat("a", 64)}
	for _, field := range []*int64{&p.Behavior.SendmsgAllowed, &p.Behavior.SendmsgDenied, &p.Behavior.SocketCreateDenied, &p.Behavior.BindMountDenied} {
		for _, invalid := range []int64{-1, 1 << 53} {
			*field = invalid
			if p.Behavior.Valid() {
				t.Fatal("invalid count accepted")
			}
			if _, _, err := digestP256(p); err == nil {
				t.Fatal("invalid count accepted in bound evidence")
			}
		}
		*field = 1<<53 - 1
		if !p.Behavior.Valid() {
			t.Fatal("valid maximum rejected")
		}
	}
}
