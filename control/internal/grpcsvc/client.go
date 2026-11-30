package grpcsvc

import (
	"context"

	"github.com/accesspq/control/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// The helpers below call the service over gRPC. They are used by the tests
// and by the command line client of the control plane.

// Client calls the AccessPQ control plane.
type Client struct {
	connection *grpc.ClientConn
	token      string
}

// NewClient connects to the control plane.
func NewClient(address string, options ...grpc.DialOption) (*Client, error) {
	return NewClientWithToken(address, "", options...)
}

// NewClientWithToken connects to the control plane, with a token.
//
// The token is sent in the `authorization` metadata of every call, like the
// JSON API expects it.
func NewClientWithToken(address, token string, options ...grpc.DialOption) (*Client, error) {
	options = append([]grpc.DialOption{
		grpc.WithDefaultCallOptions(grpc.ForceCodec(Codec{})),
	}, options...)

	connection, err := grpc.NewClient(address, options...)
	if err != nil {
		return nil, err
	}
	return &Client{connection: connection, token: token}, nil
}

// context attaches the token to a call.
func (c *Client) context(ctx context.Context) context.Context {
	if c.token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.token)
}

// Close closes the connection.
func (c *Client) Close() error {
	return c.connection.Close()
}

// GetStatus returns the status of the control plane.
func (c *Client) GetStatus(ctx context.Context) (*pb.StatusResponse, error) {
	return invokeGetStatus(c.context(ctx), c.connection)
}

// ListClients returns the nodes known by the control plane.
func (c *Client) ListClients(ctx context.Context) (*pb.ListClientsResponse, error) {
	return invokeListClients(c.context(ctx), c.connection)
}

// ListSessions returns the sessions known by the control plane.
func (c *Client) ListSessions(ctx context.Context) (*pb.ListSessionsResponse, error) {
	return invokeListSessions(c.context(ctx), c.connection)
}

// ReportEvent reports an event to the control plane.
func (c *Client) ReportEvent(
	ctx context.Context, request *pb.ReportEventRequest) (*pb.ReportEventResponse, error) {
	return invokeReportEvent(c.context(ctx), c.connection, request)
}

// invokeGetStatus calls the GetStatus method.
func invokeGetStatus(
	ctx context.Context, connection grpc.ClientConnInterface) (*pb.StatusResponse, error) {
	answer := &pb.StatusResponse{}
	if err := connection.Invoke(ctx, "/"+ServiceName+"/GetStatus", &pb.StatusRequest{}, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// invokeListClients calls the ListClients method.
func invokeListClients(
	ctx context.Context, connection grpc.ClientConnInterface) (*pb.ListClientsResponse, error) {
	answer := &pb.ListClientsResponse{}
	if err := connection.Invoke(
		ctx, "/"+ServiceName+"/ListClients", &pb.ListClientsRequest{}, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// invokeListSessions calls the ListSessions method.
func invokeListSessions(
	ctx context.Context, connection grpc.ClientConnInterface) (*pb.ListSessionsResponse, error) {
	answer := &pb.ListSessionsResponse{}
	if err := connection.Invoke(
		ctx, "/"+ServiceName+"/ListSessions", &pb.ListSessionsRequest{}, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// invokeReportEvent calls the ReportEvent method.
func invokeReportEvent(
	ctx context.Context,
	connection grpc.ClientConnInterface,
	request *pb.ReportEventRequest,
) (*pb.ReportEventResponse, error) {
	answer := &pb.ReportEventResponse{}
	if err := connection.Invoke(ctx, "/"+ServiceName+"/ReportEvent", request, answer); err != nil {
		return nil, err
	}
	return answer, nil
}
