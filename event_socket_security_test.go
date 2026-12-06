package main

import (
	"net"
	"os"
	"path/filepath"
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
}
