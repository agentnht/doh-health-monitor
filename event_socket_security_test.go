package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartEventSocketIsPrivateAtBind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.sock")
	listener, server, err := startEventSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	defer server.Close()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("event path mode=%v, want socket", info.Mode())
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("event socket permissions=%04o, want 0600", got)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("private socket is not connectable by owner: %v", err)
	}
	_ = conn.Close()

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
	defer client.CloseIdleConnections()
	request := func(method, body string) int {
		req, requestErr := http.NewRequest(method, "http://unix/_lucx/events", strings.NewReader(body))
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		response, requestErr := client.Do(req)
		if requestErr != nil {
			t.Fatalf("event socket request: %v", requestErr)
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		return response.StatusCode
	}
	if got := request(http.MethodGet, ""); got != http.StatusMethodNotAllowed {
		t.Fatalf("GET event status=%d, want 405", got)
	}
	if got := request(http.MethodPost, "not-json"); got != http.StatusBadRequest {
		t.Fatalf("malformed event status=%d, want 400", got)
	}
	if got := request(http.MethodPost, `{"id":"test","type":"health","source":"test"}`); got != http.StatusNoContent {
		t.Fatalf("valid event status=%d, want 204", got)
	}
}
