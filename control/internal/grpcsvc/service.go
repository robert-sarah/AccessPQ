// Package grpcsvc implements the gRPC service of the AccessPQ control plane.
//
// The service descriptor is written by hand, and the messages are encoded
// with the protobuf wire format, so that neither `protoc` nor the generated
// code is needed to build the control plane.
package grpcsvc

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/accesspq/control/internal/api"
	"github.com/accesspq/control/internal/metrics"
	"github.com/accesspq/control/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// The fully qualified name of the service.
const ServiceName = "accesspq.control.v1.Control"

// Codec is the protobuf codec of the service.
//
// It is registered under the name `proto`, so that the clients use the
// standard `application/grpc+proto` content type.
type Codec struct{}

// Name returns the name of the codec.
func (Codec) Name() string { return "proto" }

// Marshal encodes a message.
func (Codec) Marshal(v any) ([]byte, error) { return pb.Marshal(v) }

// Unmarshal decodes a message.
func (Codec) Unmarshal(data []byte, v any) error { return pb.Unmarshal(data, v) }

// Config describes the gRPC service.
type Config struct {
	// Address the service listens on.
	Address string
	// TLSCert is the PEM certificate, optional.
	TLSCert string
	// TLSKey is the PEM key, optional.
	TLSKey string
	// Token protects the service. When it is set, the requests must carry
	// it in the `authorization` metadata.
	Token string
	// Store holds the state of the control plane.
	Store *api.Store
	// Registry holds the metrics.
	Registry *metrics.Registry
	// Logger is the structured logger.
	Logger *slog.Logger
}

// Server is the gRPC server of the control plane.
type Server struct {
	grpc   *grpc.Server
	config Config
}

// New builds the gRPC server.
func New(config Config) (*Server, error) {
	if config.Store == nil {
		return nil, fmt.Errorf("grpcsvc: the store is required")
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}

	options := []grpc.ServerOption{
		grpc.ForceServerCodec(Codec{}),
		grpc.MaxRecvMsgSize(4 << 20),
		grpc.MaxSendMsgSize(4 << 20),
	}

	if config.TLSCert != "" && config.TLSKey != "" {
		certificate, err := tls.LoadX509KeyPair(config.TLSCert, config.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("grpcsvc: cannot load the TLS material: %w", err)
		}
		options = append(options, grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS13,
		})))
	}

	// The service is protected by the same token as the JSON API: a
	// control plane that listens on the network must not be open.
	if config.Token != "" {
		options = append(options, grpc.UnaryInterceptor(
			authInterceptor(config.Token, config.Logger)))
	}

	server := grpc.NewServer(options...)
	server.RegisterService(&serviceDesc, &service{store: config.Store, registry: config.Registry})
	return &Server{grpc: server, config: config}, nil
}

// authInterceptor rejects the calls that do not carry the token.
//
// The comparison is constant time: the token is a secret, and the timing of
// the comparison must not leak it.
func authInterceptor(token string, logger *slog.Logger) grpc.UnaryServerInterceptor {
	expected := "Bearer " + token
	return func(
		ctx context.Context,
		request any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated,
				"a valid bearer token is required")
		}
		provided := md.Get("authorization")
		if len(provided) != 1 ||
			subtle.ConstantTimeCompare([]byte(provided[0]), []byte(expected)) != 1 {
			logger.Warn("a call was refused", "method", info.FullMethod)
			return nil, status.Error(codes.Unauthenticated,
				"a valid bearer token is required")
		}
		return handler(ctx, request)
	}
}

// Run serves until the server is stopped.
func (s *Server) Run() error {
	listener, err := net.Listen("tcp", s.config.Address)
	if err != nil {
		return fmt.Errorf("grpcsvc: cannot listen on %s: %w", s.config.Address, err)
	}
	return s.grpc.Serve(listener)
}

// Stop stops the server.
func (s *Server) Stop() {
	s.grpc.GracefulStop()
}

// ControlServer is the interface implemented by the service.
type ControlServer interface {
	GetStatus(context.Context, *pb.StatusRequest) (*pb.StatusResponse, error)
	ListClients(context.Context, *pb.ListClientsRequest) (*pb.ListClientsResponse, error)
	ListSessions(context.Context, *pb.ListSessionsRequest) (*pb.ListSessionsResponse, error)
	ReportEvent(context.Context, *pb.ReportEventRequest) (*pb.ReportEventResponse, error)
}

// service implements the control plane service.
type service struct {
	store    *api.Store
	registry *metrics.Registry
}

// GetStatus returns the status of the control plane.
func (s *service) GetStatus(
	_ context.Context, _ *pb.StatusRequest) (*pb.StatusResponse, error) {
	current := s.store.Status()
	return &pb.StatusResponse{
		Version:       current.Version,
		UptimeSeconds: current.UptimeSeconds,
		Healthy:       current.Healthy,
		Connections:   int64(current.Connections),
		Sessions:      int64(current.Sessions),
		Clients:       int64(current.Clients),
		Events:        int64(current.Events),
	}, nil
}

// ListClients returns the nodes known by the control plane.
func (s *service) ListClients(
	_ context.Context, _ *pb.ListClientsRequest) (*pb.ListClientsResponse, error) {
	clients := s.store.Clients()
	out := &pb.ListClientsResponse{Clients: make([]pb.Client, 0, len(clients))}
	for _, client := range clients {
		out.Clients = append(out.Clients, pb.Client{
			ID:          client.ID,
			Address:     client.Address,
			Version:     client.Version,
			KeyExchange: client.KeyExchange,
			AEAD:        client.AEAD,
			Connections: int64(client.Connections),
			LastSeen:    client.LastSeen.Unix(),
		})
	}
	return out, nil
}

// ListSessions returns the sessions known by the control plane.
func (s *service) ListSessions(
	_ context.Context, _ *pb.ListSessionsRequest) (*pb.ListSessionsResponse, error) {
	sessions := s.store.Sessions()
	out := &pb.ListSessionsResponse{Sessions: make([]pb.Session, 0, len(sessions))}
	for _, session := range sessions {
		out.Sessions = append(out.Sessions, pb.Session{
			ID:       session.ID,
			ClientID: session.ClientID,
			Peer:     session.Peer,
			Protocol: session.Protocol,
			Bytes:    session.Bytes,
			Messages: session.Messages,
			OpenedAt: session.OpenedAt.Unix(),
		})
	}
	return out, nil
}

// ReportEvent records an event reported by a node.
func (s *service) ReportEvent(
	_ context.Context, request *pb.ReportEventRequest) (*pb.ReportEventResponse, error) {
	if request.ClientID == "" {
		return nil, status.Error(codes.InvalidArgument, "the client identifier is required")
	}

	event := api.Event{
		ClientID:  request.ClientID,
		Kind:      request.Kind,
		Detail:    request.Detail,
		Timestamp: time.Now().UTC(),
	}
	for _, session := range request.Sessions {
		event.Sessions = append(event.Sessions, api.Session{
			ID:       session.ID,
			ClientID: session.ClientID,
			Peer:     session.Peer,
			Protocol: session.Protocol,
			Bytes:    session.Bytes,
			Messages: session.Messages,
			OpenedAt: time.Unix(session.OpenedAt, 0).UTC(),
		})
	}
	s.store.Report(event)
	if s.registry != nil {
		s.registry.Events.Inc()
	}
	return &pb.ReportEventResponse{Accepted: true}, nil
}

// serviceDesc describes the service, without the generated code.
var serviceDesc = grpc.ServiceDesc{
	ServiceName: ServiceName,
	HandlerType: (*ControlServer)(nil),
	Methods: []grpc.MethodDesc{
		{
			MethodName: "GetStatus",
			Handler: unaryHandler(
				func(srv any, ctx context.Context, request *pb.StatusRequest) (any, error) {
					return srv.(ControlServer).GetStatus(ctx, request)
				},
				func() *pb.StatusRequest { return &pb.StatusRequest{} },
			),
		},
		{
			MethodName: "ListClients",
			Handler: unaryHandler(
				func(srv any, ctx context.Context, request *pb.ListClientsRequest) (any, error) {
					return srv.(ControlServer).ListClients(ctx, request)
				},
				func() *pb.ListClientsRequest { return &pb.ListClientsRequest{} },
			),
		},
		{
			MethodName: "ListSessions",
			Handler: unaryHandler(
				func(srv any, ctx context.Context, request *pb.ListSessionsRequest) (any, error) {
					return srv.(ControlServer).ListSessions(ctx, request)
				},
				func() *pb.ListSessionsRequest { return &pb.ListSessionsRequest{} },
			),
		},
		{
			MethodName: "ReportEvent",
			Handler: unaryHandler(
				func(srv any, ctx context.Context, request *pb.ReportEventRequest) (any, error) {
					return srv.(ControlServer).ReportEvent(ctx, request)
				},
				func() *pb.ReportEventRequest { return &pb.ReportEventRequest{} },
			),
		},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "control.proto",
}

// unaryHandler builds the handler of a unary method.
func unaryHandler[Req any, Resp any](
	call func(srv any, ctx context.Context, request Req) (Resp, error),
	newRequest func() Req,
) func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	return func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
		request := newRequest()
		if err := dec(request); err != nil {
			return nil, err
		}
		if interceptor == nil {
			return call(srv, ctx, request)
		}
		info := &grpc.UnaryServerInfo{Server: srv}
		handler := func(ctx context.Context, req any) (any, error) {
			return call(srv, ctx, req.(Req))
		}
		return interceptor(ctx, request, info, handler)
	}
}

// init registers the codec in the global registry, so that the clients that
// rely on the default codec find it.
func init() {
	encoding.RegisterCodec(Codec{})
}
