// SPDX-License-Identifier: BUSL-1.1

package ifpolicy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"
)

// The root helper records an administrator's approval for a daemon that
// cannot write the policy file itself (an unprivileged service account). The
// daemon decides whether a request is an administrator's; the helper, started
// as root for one connection on a socket only the service account can reach,
// decides everything it can check on its own. It accepts one request line:
// a verb and one or two entries in the codec's canonical form, never a path
// or a command. The peer must be the service account, the line must parse
// and be canonical, an interface it approves must exist on this host, and
// the result must stay consistent. It edits only the one file it was given.

const (
	// maxRequestBytes bounds one request line.
	maxRequestBytes = 32 << 10
	// maxReplyBytes bounds the reply the daemon reads back.
	maxReplyBytes = 4 << 10
	// exchangeTimeout bounds one request and its reply on either side, so a
	// peer that connects and goes quiet cannot hold a root process open.
	exchangeTimeout = 10 * time.Second
)

// Verb is what a request asks the helper to do.
type Verb string

const (
	// VerbAdd appends one approval; it refuses one that contradicts the file.
	VerbAdd Verb = "add"
	// VerbReplace records an approval the way the codec's Transition decides.
	VerbReplace Verb = "replace"
	// VerbRemove withdraws one approval.
	VerbRemove Verb = "remove"
	// VerbChange swaps one approval for another on the same interface.
	VerbChange Verb = "change"
)

// Request is one line on the socket. It carries no path: the helper edits
// only the file it was started for.
type Request[E any] struct {
	Verb  Verb
	Entry E
	// To is the entry a change ends with; unused by every other verb.
	To E
}

// Line is the request's canonical wire form, without the newline.
func (r Request[E]) Line(codec Codec[E]) string {
	line := string(r.Verb) + " " + codec.Format(r.Entry)
	if r.Verb == VerbChange {
		line += " " + codec.Format(r.To)
	}
	return line
}

// ParseRequest reads one request line. It accepts only the canonical form
// Line writes, entries that read back from the file as themselves, and a
// change within one interface that changes something, so what the helper
// logs is exactly what it did.
func ParseRequest[E any](codec Codec[E], line string) (Request[E], error) {
	fields := strings.Split(line, " ")
	verb := Verb(fields[0])
	want := 2
	switch verb {
	case VerbChange:
		want = 3
	case VerbAdd, VerbReplace, VerbRemove:
	default:
		return Request[E]{}, fmt.Errorf("request %q does not start with add, replace, remove or change", line)
	}
	if len(fields) != want {
		return Request[E]{}, fmt.Errorf("request %q is not %q followed by %d entries", line, verb, want-1)
	}
	request := Request[E]{Verb: verb}
	var err error
	if request.Entry, err = parseEntry(codec, fields[1]); err != nil {
		return Request[E]{}, err
	}
	if verb == VerbChange {
		if request.To, err = parseEntry(codec, fields[2]); err != nil {
			return Request[E]{}, err
		}
		if codec.Interface(request.To) != codec.Interface(request.Entry) {
			return Request[E]{}, fmt.Errorf("request %q changes one interface into another", line)
		}
		if codec.Format(request.To) == codec.Format(request.Entry) {
			return Request[E]{}, fmt.Errorf("request %q changes nothing", line)
		}
	}
	if canonical := request.Line(codec); canonical != line {
		return Request[E]{}, fmt.Errorf("request %q is not in canonical form %q", line, canonical)
	}
	return request, nil
}

func parseEntry[E any](codec Codec[E], text string) (E, error) {
	entry, err := codec.Parse(text)
	if err != nil {
		return entry, err
	}
	_, err = checkEntry(codec, entry)
	return entry, err
}

// Verdict is the helper's answer to one request.
type Verdict string

const (
	// VerdictAdded means the helper appended the entry.
	VerdictAdded = Verdict(Added)
	// VerdictPresent means the file already said this; nothing was written.
	VerdictPresent = Verdict(Present)
	// VerdictChanged means a replace or change rewrote the file.
	VerdictChanged = Verdict(Changed)
	// VerdictRemoved means the helper withdrew the approval.
	VerdictRemoved = Verdict(Removed)
	// VerdictInvalid means the request was not one canonical request line.
	VerdictInvalid Verdict = "invalid"
	// VerdictNotFound means the interface does not exist on this host.
	VerdictNotFound Verdict = "interface_not_found"
	// VerdictConflict means the entry contradicts one the file holds.
	VerdictConflict Verdict = "conflict"
	// VerdictAbsent means the file does not hold the entry named.
	VerdictAbsent Verdict = "absent"
	// VerdictUntrusted means the file failed the ownership check.
	VerdictUntrusted Verdict = "untrusted"
	// VerdictRefused means the peer is not the service account.
	VerdictRefused Verdict = "refused"
	// VerdictFailed means the helper could not finish for another reason.
	VerdictFailed Verdict = "failed"
)

// Reply is the helper's one-line JSON answer.
type Reply struct {
	Verdict Verdict `json:"outcome"`
	Message string  `json:"message"`
}

// Done reports whether the file now reflects the request.
func (r Reply) Done() bool {
	switch r.Verdict {
	case VerdictAdded, VerdictPresent, VerdictChanged, VerdictRemoved:
		return true
	case VerdictInvalid, VerdictNotFound, VerdictConflict, VerdictAbsent,
		VerdictUntrusted, VerdictRefused, VerdictFailed:
	}
	return false
}

// Peer is the process on the other end of the socket, as the kernel reports it.
type Peer struct {
	UID uint32
	PID int32
}

// Recorder is the helper's side: the file it edits and whom it serves.
type Recorder[E any] struct {
	// File is the policy file, with the operator trust of the installed
	// helper (root).
	File File[E]
	// AllowedUID is the only peer uid whose requests are considered: the
	// product's service account.
	AllowedUID uint32
	// Interfaces lists this host's interface names; [HostInterfaces] in the
	// installed helper.
	Interfaces func() ([]string, error)
}

// Serve answers one connection: it reads the request, decides it, writes the
// reply and returns all three for the caller to log. The line is returned as
// read, so a log shows what was asked even when it was refused; it is the
// peer's text, so log it quoted (%q).
func (r Recorder[E]) Serve(conn *net.UnixConn) (Peer, string, Reply) {
	if err := conn.SetDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return Peer{}, "", Answer(conn, Reply{Verdict: VerdictFailed, Message: "set deadline: " + err.Error()})
	}
	peer, err := peerCredentials(conn)
	if err != nil {
		return Peer{}, "", Answer(conn, Reply{
			Verdict: VerdictRefused, Message: "cannot identify the peer: " + err.Error(),
		})
	}
	line, err := readRequest(conn)
	if err != nil {
		return peer, line, Answer(conn, Reply{Verdict: VerdictInvalid, Message: err.Error()})
	}
	reply := r.Decide(peer.UID, line)
	// Deciding may have waited for the file's lock; the edit is made, so the
	// daemon must still hear about it.
	if err = conn.SetDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return peer, line, reply
	}
	return peer, line, Answer(conn, reply)
}

// Answer writes reply as the connection's one JSON line and returns it. The
// helper answers even when it cannot start deciding, so the daemon reports
// the helper's reason rather than a dropped connection.
func Answer(conn *net.UnixConn, reply Reply) Reply {
	data, err := json.Marshal(reply)
	if err == nil {
		_, _ = conn.Write(append(data, '\n'))
	}
	return reply
}

func readRequest(conn io.Reader) (string, error) {
	reader := bufio.NewReader(io.LimitReader(conn, maxRequestBytes+1))
	line, err := reader.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) > maxRequestBytes {
			return "", fmt.Errorf("request is longer than %d bytes", maxRequestBytes)
		}
		return "", errors.New("request is not one newline-terminated line")
	}
	return strings.TrimSuffix(line, "\n"), nil
}

// Decide is the whole decision on one request from uid, independent of the
// transport. Every check against the file's contents happens inside the
// file's lock, so two helpers deciding at once cannot both act on one view.
func (r Recorder[E]) Decide(uid uint32, line string) Reply {
	if uid != r.AllowedUID {
		return Reply{Verdict: VerdictRefused, Message: fmt.Sprintf(
			"uid %d may not edit approvals; only uid %d may", uid, r.AllowedUID)}
	}
	codec := r.File.Codec
	request, err := ParseRequest(codec, line)
	if err != nil {
		return Reply{Verdict: VerdictInvalid, Message: err.Error()}
	}
	// What a request approves must be an interface this host has. A removal
	// approves nothing, so it may withdraw one for an interface since gone.
	if request.Verb != VerbRemove {
		names, listErr := r.Interfaces()
		if listErr != nil {
			return Reply{Verdict: VerdictFailed, Message: "list host interfaces: " + listErr.Error()}
		}
		if iface := codec.Interface(request.Entry); !slices.Contains(names, iface) {
			return Reply{
				Verdict: VerdictNotFound, Message: fmt.Sprintf("interface %s does not exist on this host", iface),
			}
		}
	}
	var outcome Outcome
	written := codec.Format(request.Entry)
	var approval Approval[E]
	switch request.Verb {
	case VerbAdd:
		outcome, err = r.File.Add(request.Entry)
	case VerbReplace:
		outcome, approval, err = r.File.Replace(request.Entry)
		written = codec.Format(approval.Result)
	case VerbRemove:
		outcome, err = r.File.Remove(request.Entry)
	case VerbChange:
		outcome, approval, err = r.File.Change(request.Entry, request.To)
		written = codec.Format(approval.Result)
	}
	if err != nil {
		return Reply{Verdict: verdictOf(err), Message: err.Error()}
	}
	return Reply{Verdict: Verdict(outcome), Message: fmt.Sprintf("%s %s: %s %s", request.Verb, written, outcome, r.File.Path)}
}

func verdictOf(err error) Verdict {
	switch {
	case errors.Is(err, ErrUntrusted):
		return VerdictUntrusted
	case errors.Is(err, ErrConflict):
		return VerdictConflict
	case errors.Is(err, ErrAbsent):
		return VerdictAbsent
	case errors.Is(err, ErrOtherInterface):
		return VerdictInvalid
	}
	return VerdictFailed
}

// HostInterfaces is this host's interface names as the kernel lists them.
func HostInterfaces() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(interfaces))
	for _, iface := range interfaces {
		names = append(names, iface.Name)
	}
	return names, nil
}

// ErrUnavailable means no helper answered at the socket: it does not exist,
// its socket unit is stopped, or this process may not connect to it.
var ErrUnavailable = errors.New("interface approval helper is not available")

// Send asks the helper at socketPath to carry out request and returns its
// verdict. An error means there was no verdict; errors.Is(err,
// ErrUnavailable) when nothing could be reached.
func Send[E any](ctx context.Context, socketPath string, codec Codec[E], request Request[E]) (Reply, error) {
	dialer := net.Dialer{Timeout: exchangeTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) ||
			errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return Reply{}, fmt.Errorf("%w at %s: %w", ErrUnavailable, socketPath, err)
		}
		return Reply{}, fmt.Errorf("connect to %s: %w", socketPath, err)
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return Reply{}, fmt.Errorf("%s is not a unix socket", socketPath)
	}
	defer func() { _ = unixConn.Close() }()

	if err = unixConn.SetDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return Reply{}, err
	}
	if _, err = unixConn.Write([]byte(request.Line(codec) + "\n")); err != nil {
		return Reply{}, fmt.Errorf("send to %s: %w", socketPath, err)
	}
	if err = unixConn.CloseWrite(); err != nil {
		return Reply{}, fmt.Errorf("send to %s: %w", socketPath, err)
	}
	data, err := bufio.NewReader(io.LimitReader(unixConn, maxReplyBytes)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Reply{}, fmt.Errorf("read reply from %s: %w", socketPath, err)
	}
	var reply Reply
	if err = json.Unmarshal(data, &reply); err != nil || reply.Verdict == "" {
		return Reply{}, fmt.Errorf("unreadable reply from %s: %q", socketPath, data)
	}
	return reply, nil
}
