package scribe

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func TestReadLDAPMechanisms(t *testing.T) {
	const done = "\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x00\x04\x00\x04\x00"
	const entry = "\x30\x38\x02\x01\x01\x64\x33\x04\x00\x30\x2f\x30\x2d" +
		"\x04\x17SUPPORTEDsaslMECHANISMS\x31\x12\x04\x05PLAIN\x04\x09SCRAM-SHA"
	for _, tc := range []struct {
		name, wire string
		want       []any
	}{
		{"complete", entry + done, []any{"PLAIN", "SCRAM-SHA"}},
		{"long form envelope", "\x30\x81\x38" + entry[2:] + done, []any{"PLAIN", "SCRAM-SHA"}},
		{"no successful completion", entry, nil},
		{"no entry", done, nil},
		{"invalid mechanism", entry[:len(entry)-1] + "a" + done, nil},
		{"ambiguous attribute length", entry[:10] + "\x80" + entry[11:] + done, nil},
		{"oversized envelope", "\x30\x82\x10\x00", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := readLDAPMechanisms(bytes.NewBufferString(tc.wire))
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("mechanisms = %#v, want %#v", got, tc.want)
			}
		})
	}
}

const contextDone = "\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x00\x04\x00\x04\x00"

func contextEntry(dn string, attributes ...string) string {
	return contextBER(0x30, "\x02\x01\x01"+contextBER(0x64,
		contextBER(0x04, dn)+contextBER(0x30, strings.Join(attributes, ""))))
}

func contextBER(tag byte, body string) string {
	switch n := len(body); {
	case n < 128:
		return string([]byte{tag, byte(n)}) + body
	case n < 256:
		return string([]byte{tag, 0x81, byte(n)}) + body
	default:
		return string([]byte{tag, 0x82, byte(n >> 8), byte(n)}) + body
	}
}

func TestReadLDAPNamingContexts(t *testing.T) {
	attribute := func(name, values string) string {
		return contextBER(0x30, contextBER(0x04, name)+contextBER(0x31, values))
	}
	values := contextBER(0x04, "dc=one") + contextBER(0x04, "dc=two")
	contexts := attribute("namingContexts", values)
	entry := contextEntry("", contexts)
	// All nested lengths retain their BER widths as the value approaches the cap.
	paddedReply := func(size int) string {
		return contextEntry("", attribute("namingContexts", contextBER(0x04, strings.Repeat("x", size)))) + contextDone
	}
	overhead := len(paddedReply(ldapReplyLimit)) - ldapReplyLimit
	atLimit := paddedReply(ldapReplyLimit - overhead)
	for _, tc := range []struct {
		name, reply string
		count       int64
		complete    bool
	}{
		{"two values", entry + contextDone, 2, true},
		{"attribute omitted", contextEntry("") + contextDone, 0, true},
		{"empty set", contextEntry("", attribute("namingContexts", "")) + contextDone, 0, true},
		{"duplicate attribute", contextEntry("", contexts, attribute("NAMINGCONTEXTS", values)) + contextDone, 0, false},
		{"duplicate entry", entry + entry + contextDone, 0, false},
		{"non-root DN", contextEntry("cn=private", contexts) + contextDone, 0, false},
		{"wrong attribute", contextEntry("", attribute("description", values)) + contextDone, 0, false},
		{"malformed value", contextEntry("", attribute("namingContexts", "\x04\x02x")) + contextDone, 0, false},
		{"missing value set", contextEntry("", contextBER(0x30, contextBER(0x04, "namingContexts"))) + contextDone, 0, false},
		{"referral", entry + contextBER(0x30, "\x02\x01\x01"+contextBER(0x73, "\x04\x00")) + contextDone, 0, false},
		{"failed completion", entry + "\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x01\x04\x00\x04\x00", 0, false},
		{"wrong message ID", entry + "\x30\x0c\x02\x01\x02\x65\x07\x0a\x01\x00\x04\x00\x04\x00", 0, false},
		{"missing entry", contextDone, 0, false},
		{"missing completion", entry, 0, false},
		{"trailing byte inside SearchResultDone", entry + "\x30\x0d\x02\x01\x01\x65\x08\x0a\x01\x00\x04\x00\x04\x00\x00", 0, false},
		{"trailing byte inside envelope", entry + "\x30\x0d\x02\x01\x01\x65\x07\x0a\x01\x00\x04\x00\x04\x00\x00", 0, false},
		{"reply at byte limit", atLimit, 1, true},
		{"oversized reply", paddedReply(ldapReplyLimit - overhead + 1), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count, complete := readLDAPNamingContexts(strings.NewReader(tc.reply))
			if count != tc.count || complete != tc.complete {
				t.Fatalf("got (%d, %t), want (%d, %t)", count, complete, tc.count, tc.complete)
			}
		})
	}
}

func TestLDAPNamingContextsCapability(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Protocol: "tcp", Port: uint16(listener.Addr().(*net.TCPAddr).Port)}
	for _, args := range [][]any{{"namingContexts"}, {42}, {"naming_contexts_count", "extra"}} {
		if result, err := ldapRootDSE(context.Background(), target, args); err == nil || result != nil {
			t.Fatal("invalid arguments were accepted")
		}
	}
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.AcceptTCP(); err == nil {
		conn.Close()
		t.Fatal("invalid arguments dialed LDAP")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}

	if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		served <- serveNamingContexts(t.Context(), listener)
	}()

	runtime, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{CapLDAPRootDSE: ldapRootDSE}})
	if err != nil {
		t.Fatal(err)
	}
	output, err := runtime.Execute(t.Context(), sdk.Task{Target: target, Script: sdk.Script{
		ID: "ldap-context-fixture", Dialect: sdk.Sirius, Source: []byte(`
return { api_version = 1, action = function()
  return { data = sirius.call("ldap.rootdse", "naming_contexts_count") }
end }
`),
	}})
	if serveErr := <-served; serveErr != nil {
		t.Fatal(serveErr)
	}
	want := map[string]any{"complete": true, "naming_contexts_count": int64(2)}
	if err != nil || !reflect.DeepEqual(output.Data, want) {
		t.Fatalf("Lua capability data = %#v, err = %v, want %#v", output.Data, err, want)
	}
}

func serveNamingContexts(ctx context.Context, listener *net.TCPListener) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	const want = "\x30\x35\x02\x01\x01\x63\x30\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x01" +
		"\x02\x01\x02\x01\x01\x00\x87\x0bobjectClass\x30\x10\x04\x0enamingContexts"
	request := make([]byte, len(want))
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	if string(request) != want {
		return fmt.Errorf("LDAP request = %x, want %x", request, want)
	}
	attribute := contextBER(0x30, contextBER(0x04, "namingContexts")+
		contextBER(0x31, contextBER(0x04, "dc=dn-canary")+contextBER(0x04, "dc=two")))
	_, err = io.WriteString(conn, contextEntry("", attribute)+contextDone)
	return err
}

func TestLDAPNamingContextsPersistentConnection(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	served := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		const want = "\x30\x35\x02\x01\x01\x63\x30\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x01" +
			"\x02\x01\x02\x01\x01\x00\x87\x0bobjectClass\x30\x10\x04\x0enamingContexts"
		request := make([]byte, len(want))
		if _, err := io.ReadFull(conn, request); err != nil {
			served <- err
			return
		}
		if string(request) != want {
			served <- fmt.Errorf("LDAP request = %x, want %x", request, want)
			return
		}
		attribute := contextBER(0x30, contextBER(0x04, "namingContexts")+
			contextBER(0x31, contextBER(0x04, "dc=one")+contextBER(0x04, "dc=two")))
		if _, err := io.WriteString(conn, contextEntry("", attribute)+contextDone); err != nil {
			served <- err
			return
		}
		// Hold the socket open like a persistent LDAP server until the client closes.
		_, err = io.Copy(io.Discard, conn)
		served <- err
	}()

	target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Protocol: "tcp", Port: uint16(listener.Addr().(*net.TCPAddr).Port)}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	got, err := ldapRootDSE(ctx, target, []any{"naming_contexts_count"})
	want := map[string]any{"complete": true, "naming_contexts_count": int64(2)}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got = %#v, err = %v, want %#v", got, err, want)
	}
	if serveErr := <-served; serveErr != nil {
		t.Fatal(serveErr)
	}
}
