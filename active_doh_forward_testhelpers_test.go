package main

import (
	"context"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

// The factory seam keeps endpoint pinning testable without weakening TLS
// verification or adding test-only behavior to the production transport.
func sendActiveDoHWithClientFactory(
	ctx context.Context,
	candidate activedoh.Candidate,
	packet []byte,
	timeout time.Duration,
	newClient activeDoHHTTPClientFactory,
) ([]byte, error) {
	return sendActiveDoHWithClientFactoryAndMetrics(ctx, candidate, packet, timeout, newClient, nil)
}
