package grpcsvc

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/accesspq/control/internal/api"
	"github.com/accesspq/control/internal/metrics"
	"github.com/accesspq/control/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// startServer starts the gRPC service on an ephemeral port.
func startServer(t *testing.T) (string, *api.Store) {
	t.Helper()
	return startServerWithToken(t, "")
}

// startServerWithToken starts the gRPC service, protected by a token.
func startServerWithToken(t *testing.T, token string) (string, *api.Store) {
	t.Helper()

	registry := metrics.New()
	store := api.NewStore(registry, nil)

	server, err := New(Config{
		Address:  "127.0.0.1:0",
		Token:    token,
		Store:    store,
		Registry: registry,
	})
	if err != nil {
		t.Fatalf("cannot build the server: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cannot listen: %v", err)
	}

	go func() {
		_ = server.grpc.Serve(listener)
	}()
	t.Cleanup(server.Stop)

	return listener.Addr().String(), store
}

// TestTheServiceAnswers checks the four methods of the service.
func TestTheServiceAnswers(t *testing.T) {
	address, store := startServer(t)

	store.Record(api.Client{
		ID:          "node-1",
		Address:     "127.0.0.1:4433",
		Version:     "2.0.0",
		KeyExchange: "X25519MLKEM768",
		AEAD:        "aes-256-gcm",
		Connections: 5,
	})

	connection, err := grpc.NewClient(
		address,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(Codec{})),
	)
	if err != nil {
		t.Fatalf("cannot connect: %v", err)
	}
	defer connection.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	status, err := invokeGetStatus(ctx, connection)
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if status.Version == "" {
		t.Error("the version is missing")
	}
	if status.Clients != 1 {
		t.Errorf("expected one client, got %d", status.Clients)
	}

	clients, err := invokeListClients(ctx, connection)
	if err != nil {
		t.Fatalf("ListClients failed: %v", err)
	}
	if len(clients.Clients) != 1 {
		t.Fatalf("expected one client, got %d", len(clients.Clients))
	}
	if clients.Clients[0].KeyExchange != "X25519MLKEM768" {
		t.Errorf("the key exchange group was lost: %+v", clients.Clients[0])
	}

	sessions, err := invokeListSessions(ctx, connection)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions.Sessions) != 0 {
		t.Errorf("expected no session, got %d", len(sessions.Sessions))
	}

	answer, err := invokeReportEvent(ctx, connection, &pb.ReportEventRequest{
		ClientID: "node-2",
		Kind:     "heartbeat",
		Sessions: []pb.Session{{
			ID:       "session-1",
			ClientID: "node-2",
			Peer:     "10.0.0.1:4433",
			Protocol: "apq-mp",
			Bytes:    2048,
			Messages: 8,
		}},
	})
	if err != nil {
		t.Fatalf("ReportEvent failed: %v", err)
	}
	if !answer.Accepted {
		t.Error("the event was not accepted")
	}

	sessions, err = invokeListSessions(ctx, connection)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions.Sessions) != 1 || sessions.Sessions[0].Bytes != 2048 {
		t.Errorf("the session was lost: %+v", sessions.Sessions)
	}
}

// TestAnInvalidEventIsRejected checks the validation of the reports.
func TestAnInvalidEventIsRejected(t *testing.T) {
	address, _ := startServer(t)

	connection, err := grpc.NewClient(
		address,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(Codec{})),
	)
	if err != nil {
		t.Fatalf("cannot connect: %v", err)
	}
	defer connection.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := invokeReportEvent(ctx, connection, &pb.ReportEventRequest{}); err == nil {
		t.Error("a report without a client identifier was accepted")
	}
}

// TestTheServiceRequiresTheToken checks that the gRPC service refuses the
// calls that do not carry the token.
func TestTheServiceRequiresTheToken(t *testing.T) {
	address, _ := startServerWithToken(t, "a-secret-token")

	connection, err := grpc.NewClient(
		address,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(Codec{})),
	)
	if err != nil {
		t.Fatalf("cannot connect: %v", err)
	}
	defer connection.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Without a token, the call is refused.
	if _, err := invokeGetStatus(ctx, connection); err == nil {
		t.Fatal("the call without a token was accepted")
	} else if !strings.Contains(err.Error(), "Unauthenticated") {
		t.Fatalf("unexpected error: %v", err)
	}

	// With the wrong token, the call is refused too.
	wrong := metadata.New(map[string]string{"authorization": "Bearer wrong"})
	if _, err := invokeGetStatus(metadata.NewOutgoingContext(ctx, wrong), connection); err == nil {
		t.Fatal("the call with a wrong token was accepted")
	}

	// With the right token, the call succeeds.
	right := metadata.New(map[string]string{"authorization": "Bearer a-secret-token"})
	status, err := invokeGetStatus(metadata.NewOutgoingContext(ctx, right), connection)
	if err != nil {
		t.Fatalf("the call with the right token was refused: %v", err)
	}
	if status.Version == "" {
		t.Error("the version is missing")
	}
}
