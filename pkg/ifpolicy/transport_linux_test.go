// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package ifpolicy_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/ifpolicy"
)

// serveOnce listens at a temporary socket, serves one connection with
// recorder, and returns the socket path and the peer Serve saw.
func serveOnce(t *testing.T, recorder ifpolicy.Recorder[string]) (string, <-chan ifpolicy.Peer) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "approve.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	peers := make(chan ifpolicy.Peer, 1)
	go func() {
		conn, acceptErr := listener.AcceptUnix()
		if acceptErr != nil {
			close(peers)
			return
		}
		defer func() { _ = conn.Close() }()
		peer, _, _ := recorder.Serve(conn)
		peers <- peer
	}()
	return socket, peers
}

func TestSendOverTheSocket(t *testing.T) {
	parsed, err := strconv.ParseUint(strconv.Itoa(os.Getuid()), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(parsed)
	tests := []struct {
		name       string
		allowedUID uint32
		want       ifpolicy.Verdict
	}{
		{name: "the service account is recorded", allowedUID: uid, want: ifpolicy.VerdictAdded},
		{name: "any other account is refused", allowedUID: uid + 1, want: ifpolicy.VerdictRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := ifpolicy.File[string]{
				Path: filepath.Join(t.TempDir(), fileName), Trust: ifpolicy.ProcessTrust(), Codec: ifpolicy.Names{},
			}
			socket, peers := serveOnce(t, ifpolicy.Recorder[string]{
				File: file, AllowedUID: tt.allowedUID, Interfaces: ifpolicy.HostInterfaces,
			})
			reply, err := ifpolicy.Send(t.Context(), socket, ifpolicy.Names{},
				ifpolicy.Request[string]{Verb: ifpolicy.VerbAdd, Entry: "lo"})
			if err != nil {
				t.Fatal(err)
			}
			if reply.Verdict != tt.want {
				t.Fatalf("verdict = %s (%s), want %s", reply.Verdict, reply.Message, tt.want)
			}
			if peer := <-peers; peer.UID != uid || int(peer.PID) != os.Getpid() {
				t.Fatalf("peer = %+v, want uid %d pid %d", peer, uid, os.Getpid())
			}
			_, statErr := os.Stat(file.Path)
			if recorded := statErr == nil; recorded != (tt.want == ifpolicy.VerdictAdded) {
				t.Fatalf("file exists = %v after %s", recorded, reply.Verdict)
			}
		})
	}
}

func TestSendWithoutAHelper(t *testing.T) {
	_, err := ifpolicy.Send(t.Context(), filepath.Join(t.TempDir(), "missing.sock"), ifpolicy.Names{},
		ifpolicy.Request[string]{Verb: ifpolicy.VerbAdd, Entry: "lo"})
	if !errors.Is(err, ifpolicy.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

// A helper that dies before answering closes the connection with no reply:
// that is an error, not ErrUnavailable, so the daemon points at its journal.
func TestSendToAHelperThatClosesWithoutAReply(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "approve.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		if conn, acceptErr := listener.AcceptUnix(); acceptErr == nil {
			_ = conn.Close()
		}
	}()
	_, err = ifpolicy.Send(t.Context(), socket, ifpolicy.Names{}, ifpolicy.Request[string]{Verb: ifpolicy.VerbAdd, Entry: "lo"})
	if err == nil || errors.Is(err, ifpolicy.ErrUnavailable) {
		t.Fatalf("err = %v, want a no-reply error that is not ErrUnavailable", err)
	}
}
