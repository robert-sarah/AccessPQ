package pb

import (
	"bytes"
	"math"
	"testing"
)

// TestStatusRoundtrip checks the encoding of the status message.
func TestStatusRoundtrip(t *testing.T) {
	message := &StatusResponse{
		Version:       "2.0.0",
		UptimeSeconds: 12.5,
		Healthy:       true,
		Connections:   3,
		Sessions:      7,
		Clients:       2,
		Events:        11,
	}

	encoded, err := Marshal(message)
	if err != nil {
		t.Fatalf("cannot marshal: %v", err)
	}

	decoded := &StatusResponse{}
	if err := Unmarshal(encoded, decoded); err != nil {
		t.Fatalf("cannot unmarshal: %v", err)
	}

	if decoded.Version != message.Version {
		t.Errorf("the version differs: %q != %q", decoded.Version, message.Version)
	}
	if math.Abs(decoded.UptimeSeconds-message.UptimeSeconds) > 1e-9 {
		t.Errorf("the uptime differs: %v != %v", decoded.UptimeSeconds, message.UptimeSeconds)
	}
	if !decoded.Healthy {
		t.Error("the health flag was lost")
	}
	if decoded.Connections != message.Connections ||
		decoded.Sessions != message.Sessions ||
		decoded.Clients != message.Clients ||
		decoded.Events != message.Events {
		t.Errorf("the counters differ: %+v != %+v", decoded, message)
	}
}

// TestClientsRoundtrip checks the encoding of a list of clients.
func TestClientsRoundtrip(t *testing.T) {
	message := &ListClientsResponse{Clients: []Client{
		{
			ID:          "node-1",
			Address:     "127.0.0.1:4433",
			Version:     "2.0.0",
			KeyExchange: "X25519MLKEM768",
			AEAD:        "aes-256-gcm",
			Connections: 4,
			LastSeen:    1_700_000_000,
		},
		{
			ID:          "node-2",
			Address:     "127.0.0.2:4433",
			Version:     "2.0.0",
			KeyExchange: "X25519MLKEM768",
			AEAD:        "chacha20-poly1305",
			Connections: 1,
			LastSeen:    1_700_000_001,
		},
	}}

	encoded, err := Marshal(message)
	if err != nil {
		t.Fatalf("cannot marshal: %v", err)
	}

	decoded := &ListClientsResponse{}
	if err := Unmarshal(encoded, decoded); err != nil {
		t.Fatalf("cannot unmarshal: %v", err)
	}

	if len(decoded.Clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(decoded.Clients))
	}
	if decoded.Clients[0].ID != "node-1" || decoded.Clients[1].ID != "node-2" {
		t.Errorf("the clients are in the wrong order: %+v", decoded.Clients)
	}
	if decoded.Clients[0].KeyExchange != "X25519MLKEM768" {
		t.Errorf("the key exchange group was lost: %+v", decoded.Clients[0])
	}
	if decoded.Clients[1].Connections != 1 {
		t.Errorf("the connection count was lost: %+v", decoded.Clients[1])
	}
}

// TestReportRoundtrip checks the encoding of an event report.
func TestReportRoundtrip(t *testing.T) {
	message := &ReportEventRequest{
		ClientID: "node-1",
		Kind:     "heartbeat",
		Detail:   "all good",
		Sessions: []Session{{
			ID:       "session-1",
			ClientID: "node-1",
			Peer:     "10.0.0.1:4433",
			Protocol: "apq-mp",
			Bytes:    4096,
			Messages: 12,
			OpenedAt: 1_700_000_000,
		}},
	}

	encoded, err := Marshal(message)
	if err != nil {
		t.Fatalf("cannot marshal: %v", err)
	}

	decoded := &ReportEventRequest{}
	if err := Unmarshal(encoded, decoded); err != nil {
		t.Fatalf("cannot unmarshal: %v", err)
	}

	if decoded.ClientID != "node-1" || decoded.Kind != "heartbeat" || decoded.Detail != "all good" {
		t.Errorf("the report was lost: %+v", decoded)
	}
	if len(decoded.Sessions) != 1 || decoded.Sessions[0].Bytes != 4096 {
		t.Errorf("the sessions were lost: %+v", decoded.Sessions)
	}
}

// TestTruncatedMessagesAreRejected checks that a message cut in the middle
// of a field is refused.
//
// A message cut on a field boundary stays valid — the missing field simply
// keeps its default value — so the test truncates a length delimited field.
func TestTruncatedMessagesAreRejected(t *testing.T) {
	encoded, err := Marshal(&StatusResponse{
		Version:       "accesspq-control-2.0.0",
		Healthy:       true,
		UptimeSeconds: 3.5,
	})
	if err != nil {
		t.Fatalf("cannot marshal: %v", err)
	}

	// The cuts below all fall inside a field: inside the healthy boolean,
	// inside the fixed64 uptime, and inside the version string.
	for _, cut := range []int{1, 3, 5, 12, 20} {
		decoded := &StatusResponse{}
		if err := Unmarshal(encoded[:len(encoded)-cut], decoded); err == nil {
			t.Fatalf("a message truncated by %d bytes was accepted", cut)
		}
	}
}

// TestUnknownFieldsAreIgnored checks that the decoder tolerates the fields it
// does not know, as the protobuf specification requires.
func TestUnknownFieldsAreIgnored(t *testing.T) {
	encoded, err := Marshal(&StatusResponse{Version: "2.0.0"})
	if err != nil {
		t.Fatalf("cannot marshal: %v", err)
	}

	// Append an unknown field 15, of the varint type.
	unknown := append([]byte{}, encoded...)
	unknown = append(unknown, 0x78, 0x2a)

	decoded := &StatusResponse{}
	if err := Unmarshal(unknown, decoded); err != nil {
		t.Fatalf("an unknown field was rejected: %v", err)
	}
	if decoded.Version != "2.0.0" {
		t.Errorf("the version was lost: %q", decoded.Version)
	}
}

// TestEmptyMessagesAreSupported checks that the empty requests are handled.
func TestEmptyMessagesAreSupported(t *testing.T) {
	for _, message := range []any{&StatusRequest{}, &ListClientsRequest{}, &ListSessionsRequest{}} {
		encoded, err := Marshal(message)
		if err != nil {
			t.Fatalf("cannot marshal %T: %v", message, err)
		}
		if !bytes.Equal(encoded, []byte{}) {
			t.Errorf("an empty message encoded to %d bytes", len(encoded))
		}
	}
}
