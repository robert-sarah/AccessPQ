// Package config holds the configuration of the control plane.
package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Config describes the runtime configuration of the control plane.
type Config struct {
	// HTTPAddr is the address of the JSON API.
	HTTPAddr string
	// GRPCAddr is the address of the gRPC service.
	GRPCAddr string
	// MetricsAddr is the address of the Prometheus endpoint.
	MetricsAddr string
	// TLSCert is the PEM certificate of the gRPC service, optional.
	TLSCert string
	// TLSKey is the PEM key of the gRPC service, optional.
	TLSKey string
	// APIToken protects the write endpoints, optional.
	APIToken string
	// Directory enables the optional identity directory. It is disabled by
	// default: the directory is a point of trust, and it must be chosen
	// explicitly.
	Directory bool
	// DirectoryOrganization is the scope of the names published in the
	// directory, optional.
	DirectoryOrganization string
	// StatePath is the file where the state of the control plane is
	// persisted. An empty value disables the persistence.
	StatePath string
}

// Validate checks the configuration.
func (c Config) Validate() error {
	var problems []error

	for name, address := range map[string]string{
		"http":    c.HTTPAddr,
		"grpc":    c.GRPCAddr,
		"metrics": c.MetricsAddr,
	} {
		if address == "" {
			problems = append(problems, fmt.Errorf("the %s address is empty", name))
			continue
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			problems = append(problems, fmt.Errorf("the %s address is invalid: %w", name, err))
			continue
		}
		if host == "" {
			problems = append(problems, fmt.Errorf("the %s address must name a host", name))
		}
		if port == "" || port == "0" {
			problems = append(problems, fmt.Errorf("the %s address must name a port", name))
		}
	}

	// The three listeners must not share the same address.
	seen := map[string]string{}
	for name, address := range map[string]string{
		"http":    c.HTTPAddr,
		"grpc":    c.GRPCAddr,
		"metrics": c.MetricsAddr,
	} {
		if previous, ok := seen[address]; ok {
			problems = append(problems, fmt.Errorf(
				"the %s and %s listeners share the address %s", previous, name, address))
		}
		seen[address] = name
	}

	if (c.TLSCert == "") != (c.TLSKey == "") {
		problems = append(problems, errors.New(
			"the TLS certificate and the TLS key must be provided together"))
	}

	return errors.Join(problems...)
}

// Redacted returns the configuration with the secrets removed, for the logs.
func (c Config) Redacted() map[string]string {
	token := ""
	if c.APIToken != "" {
		token = "<redacted>"
	}
	return map[string]string{
		"http":                   c.HTTPAddr,
		"grpc":                   c.GRPCAddr,
		"metrics":                c.MetricsAddr,
		"tls-cert":               c.TLSCert,
		"tls-key":                c.TLSKey,
		"token":                  token,
		"directory":              strconv.FormatBool(c.Directory),
		"directory-organization": c.DirectoryOrganization,
		"state":                  c.StatePath,
	}
}

// String describes the configuration.
func (c Config) String() string {
	return strings.Join([]string{
		"http=" + c.HTTPAddr,
		"grpc=" + c.GRPCAddr,
		"metrics=" + c.MetricsAddr,
		"directory=" + strconv.FormatBool(c.Directory),
		"state=" + c.StatePath,
	}, " ")
}
