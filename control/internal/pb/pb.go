// Package pb holds the messages of the AccessPQ control plane gRPC service.
//
// The messages are encoded by hand, with the protobuf wire format, so that
// the build does not need `protoc`: the schema is small, and the encoder is
// covered by the unit tests of the package.
//
// The schema is:
//
//	message StatusRequest {}
//	message StatusResponse {
//	  string version = 1;
//	  double uptime_seconds = 2;
//	  bool healthy = 3;
//	  int64 connections = 4;
//	  int64 sessions = 5;
//	  int64 clients = 6;
//	  int64 events = 7;
//	}
//	message Client {
//	  string id = 1;
//	  string address = 2;
//	  string version = 3;
//	  string key_exchange = 4;
//	  string aead = 5;
//	  int64 connections = 6;
//	  int64 last_seen = 7;
//	}
//	message ListClientsRequest {}
//	message ListClientsResponse { repeated Client clients = 1; }
//	message Session {
//	  string id = 1;
//	  string client_id = 2;
//	  string peer = 3;
//	  string protocol = 4;
//	  uint64 bytes = 5;
//	  uint64 messages = 6;
//	  int64 opened_at = 7;
//	}
//	message ListSessionsRequest {}
//	message ListSessionsResponse { repeated Session sessions = 1; }
//	message ReportEventRequest {
//	  string client_id = 1;
//	  string kind = 2;
//	  string detail = 3;
//	  repeated Session sessions = 4;
//	}
//	message ReportEventResponse { bool accepted = 1; }
package pb

import (
	"encoding/binary"
	"fmt"
	"math"
)

// StatusRequest asks for the status of the control plane.
type StatusRequest struct{}

// StatusResponse describes the state of the control plane.
type StatusResponse struct {
	Version       string
	UptimeSeconds float64
	Healthy       bool
	Connections   int64
	Sessions      int64
	Clients       int64
	Events        int64
}

// Client describes a node.
type Client struct {
	ID          string
	Address     string
	Version     string
	KeyExchange string
	AEAD        string
	Connections int64
	LastSeen    int64
}

// ListClientsRequest asks for the list of the nodes.
type ListClientsRequest struct{}

// ListClientsResponse holds the list of the nodes.
type ListClientsResponse struct {
	Clients []Client
}

// Session describes a session.
type Session struct {
	ID       string
	ClientID string
	Peer     string
	Protocol string
	Bytes    uint64
	Messages uint64
	OpenedAt int64
}

// ListSessionsRequest asks for the list of the sessions.
type ListSessionsRequest struct{}

// ListSessionsResponse holds the list of the sessions.
type ListSessionsResponse struct {
	Sessions []Session
}

// ReportEventRequest carries an event reported by a node.
type ReportEventRequest struct {
	ClientID string
	Kind     string
	Detail   string
	Sessions []Session
}

// ReportEventResponse is the answer to an event report.
type ReportEventResponse struct {
	Accepted bool
}

// Wire types of the protobuf encoding.
const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

// Marshal encodes a message with the protobuf wire format.
func Marshal(message any) ([]byte, error) {
	switch m := message.(type) {
	case *StatusRequest, *ListClientsRequest, *ListSessionsRequest:
		return []byte{}, nil
	case *StatusResponse:
		return marshalStatus(m)
	case *ListClientsResponse:
		return marshalClients(m)
	case *ListSessionsResponse:
		return marshalSessions(m)
	case *ReportEventRequest:
		return marshalReport(m)
	case *ReportEventResponse:
		return marshalReportResponse(m)
	default:
		return nil, fmt.Errorf("pb: unsupported message %T", message)
	}
}

// Unmarshal decodes a message with the protobuf wire format.
func Unmarshal(data []byte, message any) error {
	switch m := message.(type) {
	case *StatusRequest, *ListClientsRequest, *ListSessionsRequest:
		return nil
	case *StatusResponse:
		return unmarshalStatus(data, m)
	case *ListClientsResponse:
		return unmarshalClients(data, m)
	case *ListSessionsResponse:
		return unmarshalSessions(data, m)
	case *ReportEventRequest:
		return unmarshalReport(data, m)
	case *ReportEventResponse:
		return unmarshalReportResponse(data, m)
	default:
		return fmt.Errorf("pb: unsupported message %T", message)
	}
}

func marshalStatus(m *StatusResponse) ([]byte, error) {
	var out []byte
	out = appendString(out, 1, m.Version)
	out = appendDouble(out, 2, m.UptimeSeconds)
	out = appendBool(out, 3, m.Healthy)
	out = appendVarintField(out, 4, uint64(m.Connections))
	out = appendVarintField(out, 5, uint64(m.Sessions))
	out = appendVarintField(out, 6, uint64(m.Clients))
	out = appendVarintField(out, 7, uint64(m.Events))
	return out, nil
}

func unmarshalStatus(data []byte, m *StatusResponse) error {
	return walk(data, func(field int, wire int, value []byte, number uint64) error {
		switch {
		case field == 1 && wire == wireBytes:
			m.Version = string(value)
		case field == 2 && wire == wireFixed64:
			m.UptimeSeconds = math.Float64frombits(binary.LittleEndian.Uint64(value))
		case field == 3 && wire == wireVarint:
			m.Healthy = number != 0
		case field == 4 && wire == wireVarint:
			m.Connections = int64(number)
		case field == 5 && wire == wireVarint:
			m.Sessions = int64(number)
		case field == 6 && wire == wireVarint:
			m.Clients = int64(number)
		case field == 7 && wire == wireVarint:
			m.Events = int64(number)
		}
		return nil
	})
}

func marshalClients(m *ListClientsResponse) ([]byte, error) {
	var out []byte
	for i := range m.Clients {
		encoded, err := marshalClient(&m.Clients[i])
		if err != nil {
			return nil, err
		}
		out = appendBytes(out, 1, encoded)
	}
	return out, nil
}

func marshalClient(c *Client) ([]byte, error) {
	var out []byte
	out = appendString(out, 1, c.ID)
	out = appendString(out, 2, c.Address)
	out = appendString(out, 3, c.Version)
	out = appendString(out, 4, c.KeyExchange)
	out = appendString(out, 5, c.AEAD)
	out = appendVarintField(out, 6, uint64(c.Connections))
	out = appendVarintField(out, 7, uint64(c.LastSeen))
	return out, nil
}

func unmarshalClients(data []byte, m *ListClientsResponse) error {
	return walk(data, func(field int, wire int, value []byte, number uint64) error {
		if field == 1 && wire == wireBytes {
			client := Client{}
			if err := unmarshalClient(value, &client); err != nil {
				return err
			}
			m.Clients = append(m.Clients, client)
		}
		return nil
	})
}

func unmarshalClient(data []byte, c *Client) error {
	return walk(data, func(field int, wire int, value []byte, number uint64) error {
		switch {
		case field == 1 && wire == wireBytes:
			c.ID = string(value)
		case field == 2 && wire == wireBytes:
			c.Address = string(value)
		case field == 3 && wire == wireBytes:
			c.Version = string(value)
		case field == 4 && wire == wireBytes:
			c.KeyExchange = string(value)
		case field == 5 && wire == wireBytes:
			c.AEAD = string(value)
		case field == 6 && wire == wireVarint:
			c.Connections = int64(number)
		case field == 7 && wire == wireVarint:
			c.LastSeen = int64(number)
		}
		return nil
	})
}

func marshalSessions(m *ListSessionsResponse) ([]byte, error) {
	var out []byte
	for i := range m.Sessions {
		encoded, err := marshalSession(&m.Sessions[i])
		if err != nil {
			return nil, err
		}
		out = appendBytes(out, 1, encoded)
	}
	return out, nil
}

func marshalSession(s *Session) ([]byte, error) {
	var out []byte
	out = appendString(out, 1, s.ID)
	out = appendString(out, 2, s.ClientID)
	out = appendString(out, 3, s.Peer)
	out = appendString(out, 4, s.Protocol)
	out = appendVarintField(out, 5, s.Bytes)
	out = appendVarintField(out, 6, s.Messages)
	out = appendVarintField(out, 7, uint64(s.OpenedAt))
	return out, nil
}

func unmarshalSessions(data []byte, m *ListSessionsResponse) error {
	return walk(data, func(field int, wire int, value []byte, number uint64) error {
		if field == 1 && wire == wireBytes {
			session := Session{}
			if err := unmarshalSession(value, &session); err != nil {
				return err
			}
			m.Sessions = append(m.Sessions, session)
		}
		return nil
	})
}

func unmarshalSession(data []byte, s *Session) error {
	return walk(data, func(field int, wire int, value []byte, number uint64) error {
		switch {
		case field == 1 && wire == wireBytes:
			s.ID = string(value)
		case field == 2 && wire == wireBytes:
			s.ClientID = string(value)
		case field == 3 && wire == wireBytes:
			s.Peer = string(value)
		case field == 4 && wire == wireBytes:
			s.Protocol = string(value)
		case field == 5 && wire == wireVarint:
			s.Bytes = number
		case field == 6 && wire == wireVarint:
			s.Messages = number
		case field == 7 && wire == wireVarint:
			s.OpenedAt = int64(number)
		}
		return nil
	})
}

func marshalReport(m *ReportEventRequest) ([]byte, error) {
	var out []byte
	out = appendString(out, 1, m.ClientID)
	out = appendString(out, 2, m.Kind)
	out = appendString(out, 3, m.Detail)
	for i := range m.Sessions {
		encoded, err := marshalSession(&m.Sessions[i])
		if err != nil {
			return nil, err
		}
		out = appendBytes(out, 4, encoded)
	}
	return out, nil
}

func unmarshalReport(data []byte, m *ReportEventRequest) error {
	return walk(data, func(field int, wire int, value []byte, number uint64) error {
		switch {
		case field == 1 && wire == wireBytes:
			m.ClientID = string(value)
		case field == 2 && wire == wireBytes:
			m.Kind = string(value)
		case field == 3 && wire == wireBytes:
			m.Detail = string(value)
		case field == 4 && wire == wireBytes:
			session := Session{}
			if err := unmarshalSession(value, &session); err != nil {
				return err
			}
			m.Sessions = append(m.Sessions, session)
		}
		return nil
	})
}

func marshalReportResponse(m *ReportEventResponse) ([]byte, error) {
	var out []byte
	out = appendBool(out, 1, m.Accepted)
	return out, nil
}

func unmarshalReportResponse(data []byte, m *ReportEventResponse) error {
	return walk(data, func(field int, wire int, value []byte, number uint64) error {
		if field == 1 && wire == wireVarint {
			m.Accepted = number != 0
		}
		return nil
	})
}

// walk decodes a protobuf message and calls the visitor for every field.
func walk(data []byte, visit func(field int, wire int, value []byte, number uint64) error) error {
	offset := 0
	for offset < len(data) {
		tag, read := binary.Uvarint(data[offset:])
		if read <= 0 {
			return fmt.Errorf("pb: invalid tag")
		}
		offset += read
		field := int(tag >> 3)
		wire := int(tag & 0x7)

		switch wire {
		case wireVarint:
			number, read := binary.Uvarint(data[offset:])
			if read <= 0 {
				return fmt.Errorf("pb: invalid varint")
			}
			offset += read
			if err := visit(field, wire, nil, number); err != nil {
				return err
			}
		case wireFixed64:
			if offset+8 > len(data) {
				return fmt.Errorf("pb: truncated fixed64")
			}
			value := data[offset : offset+8]
			offset += 8
			if err := visit(field, wire, value, 0); err != nil {
				return err
			}
		case wireBytes:
			length, read := binary.Uvarint(data[offset:])
			if read <= 0 {
				return fmt.Errorf("pb: invalid length")
			}
			offset += read
			if uint64(len(data)-offset) < length {
				return fmt.Errorf("pb: truncated field")
			}
			value := data[offset : offset+int(length)]
			offset += int(length)
			if err := visit(field, wire, value, 0); err != nil {
				return err
			}
		case wireFixed32:
			if offset+4 > len(data) {
				return fmt.Errorf("pb: truncated fixed32")
			}
			value := data[offset : offset+4]
			offset += 4
			if err := visit(field, wire, value, 0); err != nil {
				return err
			}
		default:
			return fmt.Errorf("pb: unsupported wire type %d", wire)
		}
	}
	return nil
}

// appendString appends a length delimited field.
func appendString(out []byte, field int, value string) []byte {
	if value == "" {
		return out
	}
	return appendBytes(out, field, []byte(value))
}

// appendBytes appends a length delimited field.
func appendBytes(out []byte, field int, value []byte) []byte {
	out = appendTag(out, field, wireBytes)
	out = binary.AppendUvarint(out, uint64(len(value)))
	return append(out, value...)
}

// appendVarintField appends a varint field.
func appendVarintField(out []byte, field int, value uint64) []byte {
	if value == 0 {
		return out
	}
	out = appendTag(out, field, wireVarint)
	return binary.AppendUvarint(out, value)
}

// appendBool appends a boolean field.
func appendBool(out []byte, field int, value bool) []byte {
	if !value {
		return out
	}
	out = appendTag(out, field, wireVarint)
	return binary.AppendUvarint(out, 1)
}

// appendDouble appends a 64 bit floating point field.
func appendDouble(out []byte, field int, value float64) []byte {
	out = appendTag(out, field, wireFixed64)
	var buffer [8]byte
	binary.LittleEndian.PutUint64(buffer[:], math.Float64bits(value))
	return append(out, buffer[:]...)
}

// appendTag appends a field tag.
func appendTag(out []byte, field int, wire int) []byte {
	return binary.AppendUvarint(out, uint64(field)<<3|uint64(wire))
}
