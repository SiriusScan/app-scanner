package scribe

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SiriusScan/go-api/sirius"
)

func udpHexLoopbackServer(t *testing.T, requests, replies []string, stablePeer bool) (int, <-chan error) {
	t.Helper()
	if len(requests) != len(replies) {
		t.Fatalf("fixture has %d requests and %d replies", len(requests), len(replies))
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 65507)
		var peer string
		for i, request := range requests {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				done <- fmt.Errorf("read request %d: %w", i+1, err)
				return
			}
			if string(buf[:n]) != request {
				done <- fmt.Errorf("request %d = %x, want %x", i+1, buf[:n], request)
				return
			}
			if stablePeer {
				if i == 0 {
					peer = addr.String()
				} else if addr.String() != peer {
					done <- fmt.Errorf("request %d came from %s, want %s", i+1, addr, peer)
					return
				}
			}
			if _, _, err := conn.WriteMsgUDP([]byte(replies[i]), nil, addr); err != nil {
				done <- fmt.Errorf("write reply %d: %w", i+1, err)
				return
			}
		}
		done <- nil
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port, done
}

func runUDPRunnerFixture(t *testing.T, port int, id, body string) ([]sirius.Vulnerability, Summary) {
	t.Helper()
	repo := newFixtureRepo(t)
	repo.add(id, "return {api_version = 1, action = function(target, args)\n"+body+"\nend}", map[string]any{
		"capabilities": []string{CapUDPExchange},
		"title":        "UDP hex fixture",
		"cve":          []string{"CVE-2099-0141"},
	})
	runner := newTestRunner(t, repo.catalog(nil), Options{ScriptTimeout: 5 * time.Second})
	records, summary, err := runner.RunForHost(t.Context(), HostFacts{
		IP:    "127.0.0.1",
		Ports: []PortFact{{Port: port, Protocol: "udp", State: "open", Service: "udp-fixture"}},
	}, Selection{IDs: []string{id}})
	if err != nil {
		t.Fatal(err)
	}
	return records, summary
}

func requireUDPFixtureCompletion(t *testing.T, summary Summary, done <-chan error) {
	t.Helper()
	if summary.Completed != 1 || summary.Failed != 0 || len(summary.Unsupported) != 0 {
		t.Fatalf("summary = %+v, want one completed task", summary)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRunnerUDPHexSingleAndSequenceExchange(t *testing.T) {
	t.Run("single_default_limit", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t, []string{"\x00\x80\x82\xff"}, []string{"\xff\x82\x80\x00"}, false)
		records, summary := runUDPRunnerFixture(t, port, "udp-hex-single-default", `
local r = sirius.call("udp.exchange", "008082FF", nil, {encoding = "hex"})
assert(r.data_hex == "ff828000" and r.data == nil)
return {verdict = "unknown", data = {patch_review_candidate = true, reply_hex = r.data_hex}}
`)
		requireUDPFixtureCompletion(t, summary, done)
		if len(records) != 1 {
			t.Fatalf("got %d records, want 1", len(records))
		}
		if data, ok := records[0].Metadata["data"].(map[string]any); !ok || data["reply_hex"] != "ff828000" {
			t.Fatalf("record data = %#v, want reply_hex ff828000", records[0].Metadata["data"])
		}
	})

	t.Run("single_explicit_limit_and_empty_datagram", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t, []string{"", "\x01\x02"}, []string{"\xde\xad\xbe\xef", ""}, false)
		_, summary := runUDPRunnerFixture(t, port, "udp-hex-single-explicit", `
local r1 = sirius.call("udp.exchange", "", 4, {encoding = "hex"})
assert(r1.data_hex == "deadbeef" and r1.data == nil)
local r2 = sirius.call("udp.exchange", "0102", 4, {encoding = "hex"})
assert(r2.data_hex == "" and r2.data == nil)
return {verdict = "unknown"}
`)
		requireUDPFixtureCompletion(t, summary, done)
	})

	t.Run("sequence_same_socket", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t,
			[]string{"\x80\xff", "", "\x00\x01\xfe"}, []string{"\x00\xff", "", "\xfe\x01\x00"}, true)
		_, summary := runUDPRunnerFixture(t, port, "udp-hex-sequence", `
local r = sirius.call("udp.exchange", {"80FF", "", "0001FE"}, 16, {encoding = "hex"})
assert(#r == 3 and r.data_hex == nil)
assert(r[1].data_hex == "00ff" and r[1].data == nil)
assert(r[2].data_hex == "" and r[2].data == nil)
assert(r[3].data_hex == "fe0100" and r[3].data == nil)
return {verdict = "unknown"}
`)
		requireUDPFixtureCompletion(t, summary, done)
	})
}

func TestRunnerUDPHexPlanValidationBeforeSend(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	port := conn.LocalAddr().(*net.UDPAddr).Port

	records, summary := runUDPRunnerFixture(t, port, "udp-hex-invalid-plans", `
local hex = {encoding = "hex"}
local max_payload = string.rep("80", 65507)
local too_many = {}
for i = 1, 17 do too_many[i] = "00" end
local cases = {
  function() sirius.call("udp.exchange", "00", nil, {}) end,
  function() sirius.call("udp.exchange", "00", nil, {encoding = "HEX"}) end,
  function() sirius.call("udp.exchange", "00", nil, {encoding = "text"}) end,
  function() sirius.call("udp.exchange", "00", nil, {encoding = 1}) end,
  function() sirius.call("udp.exchange", "00", nil, {encoding = "hex", extra = true}) end,
  function() sirius.call("udp.exchange", "00", hex) end,
  function() sirius.call("udp.exchange", "0", nil, hex) end,
  function() sirius.call("udp.exchange", "gg", nil, hex) end,
  function() sirius.call("udp.exchange", "0x00", nil, hex) end,
  function() sirius.call("udp.exchange", "00 0", nil, hex) end,
  function() sirius.call("udp.exchange", string.rep("80", 65508), nil, hex) end,
  function() sirius.call("udp.exchange", "", 0, hex) end,
  function() sirius.call("udp.exchange", "", -1, hex) end,
  function() sirius.call("udp.exchange", "", 65508, hex) end,
  function() sirius.call("udp.exchange", "", "8", hex) end,
  function() sirius.call("udp.exchange", "", 1.5, hex) end,
  function() sirius.call("udp.exchange", {}, nil, hex) end,
  function() sirius.call("udp.exchange", too_many, nil, hex) end,
  function() sirius.call("udp.exchange", {"00", "zz"}, nil, hex) end,
  function() sirius.call("udp.exchange", {"00", "00", "00", "00", "00", "00", "00", "00"}, 65507, hex) end,
  function()
    -- 448 KiB + 1 decoded bytes, under the 1 MiB hex conversion ceiling.
    sirius.call("udp.exchange", {
      max_payload, max_payload, max_payload, max_payload,
      max_payload, max_payload, max_payload, string.rep("80", 204)
    }, nil, hex)
  end,
}
local checked = 0
for i, call in ipairs(cases) do
  local ok, err = pcall(call)
  assert(not ok and type(err) == "string" and err ~= "", "invalid UDP plan " .. i)
  checked = checked + 1
end
return {verdict = "unknown", data = {patch_review_candidate = true, checked = checked}}
`)
	if summary.Completed != 1 || summary.Failed != 0 || len(records) != 1 {
		t.Fatalf("summary = %+v, records = %d, want one completed task and one record", summary, len(records))
	}
	if data, ok := records[0].Metadata["data"].(map[string]any); !ok || data["checked"] != int64(21) {
		t.Fatalf("record data = %#v, want checked = 21", records[0].Metadata["data"])
	}

	records, summary = runUDPRunnerFixture(t, port, "udp-hex-invalid-uncaught", `
sirius.call("udp.exchange", "zz", nil, {encoding = "hex"})
`)
	if summary.Failed != 1 || summary.Completed != 0 || len(records) != 0 || len(summary.Failures) != 1 {
		t.Fatalf("summary = %+v, records = %d, want one failed task and no records", summary, len(records))
	}

	if err := conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65507)
	if n, addr, err := conn.ReadFrom(buf); err == nil {
		t.Fatalf("invalid UDP plan sent a %d-byte datagram from %s", n, addr)
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("ReadFrom = %v, want timeout", err)
	}
}

func TestRunnerUDPHexOversizeAtomicFailure(t *testing.T) {
	const nineBytes = "\x00\x01\x02\x03\x04\x05\x06\x07\x08"

	t.Run("single_oversize_pcall", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t, []string{"\x01\x02"}, []string{nineBytes}, false)
		_, summary := runUDPRunnerFixture(t, port, "udp-hex-oversize-caught", `
local ok, err = pcall(sirius.call, "udp.exchange", "0102", 8, {encoding = "hex"})
assert(not ok and string.find(tostring(err), "reply exceeds 8 bytes", 1, true) ~= nil)
return {verdict = "unknown"}
`)
		requireUDPFixtureCompletion(t, summary, done)
	})

	t.Run("single_oversize_uncaught_fails_task", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t, []string{"\x01\x02"}, []string{nineBytes}, false)
		records, summary := runUDPRunnerFixture(t, port, "udp-hex-oversize-uncaught", `
sirius.call("udp.exchange", "0102", 8, {encoding = "hex"})
`)
		if summary.Failed != 1 || summary.Completed != 0 || len(records) != 0 ||
			!strings.Contains(strings.Join(summary.Failures, "\n"), "reply exceeds 8 bytes") {
			t.Fatalf("summary = %+v, records = %d, want one oversize failure and no records", summary, len(records))
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("sequence_second_datagram_oversize_discards_first", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t, []string{"\x00", "\xff"}, []string{"\x80", "\x00\x82"}, true)
		_, summary := runUDPRunnerFixture(t, port, "udp-hex-oversize-second", `
local ok, err = pcall(sirius.call, "udp.exchange", {"00", "ff"}, 1, {encoding = "hex"})
assert(not ok and string.find(tostring(err), "reply exceeds 1 bytes", 1, true) ~= nil)
return {verdict = "unknown"}
`)
		requireUDPFixtureCompletion(t, summary, done)
	})

	t.Run("aggregate_budget_overflow", func(t *testing.T) {
		maxReply := strings.Repeat("\x80", 65507)
		probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		n, _, err := probe.WriteMsgUDP([]byte(maxReply), nil, probe.LocalAddr().(*net.UDPAddr))
		_ = probe.Close()
		if errors.Is(err, syscall.EMSGSIZE) {
			t.Skipf("loopback datagram limit is below 65507 bytes: %v", err)
		}
		if err != nil || n != len(maxReply) {
			t.Fatalf("loopback probe wrote %d of %d bytes: %v", n, len(maxReply), err)
		}

		requests, replies := make([]string, 8), make([]string, 8)
		for i := range requests {
			requests[i], replies[i] = "\x00", maxReply
		}
		replies[7] = strings.Repeat("\x80", 204)
		port, done := udpHexLoopbackServer(t, requests, replies, true)
		_, summary := runUDPRunnerFixture(t, port, "udp-hex-oversize-budget", `
local ok, err = pcall(sirius.call, "udp.exchange", {"00", "00", "00", "00", "00", "00", "00", "00"}, nil, {encoding = "hex"})
assert(not ok and string.find(tostring(err), "reply exceeds 203 bytes", 1, true) ~= nil)
return {verdict = "unknown"}
`)
		requireUDPFixtureCompletion(t, summary, done)
	})
}

func TestRunnerUDPLegacyTextParity(t *testing.T) {
	t.Run("single_and_sequence_text", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t, []string{"ping", "first", "", "third"}, []string{"pong", "r1", "", "r3"}, false)
		_, summary := runUDPRunnerFixture(t, port, "udp-legacy-text", `
local s = sirius.call("udp.exchange", "ping")
assert(s.data == "pong" and s.data_hex == nil)
local seq = sirius.call("udp.exchange", {"first", "", "third"}, 8)
assert(#seq == 3 and seq.data == nil and seq.data_hex == nil)
assert(seq[1].data == "r1" and seq[1].data_hex == nil)
assert(seq[2].data == "" and seq[2].data_hex == nil)
assert(seq[3].data == "r3" and seq[3].data_hex == nil)
local ok, err = pcall(sirius.call, "udp.exchange", "ping", nil)
assert(not ok and string.find(tostring(err), "reply limit must be an integer", 1, true) ~= nil)
return {verdict = "unknown"}
`)
		requireUDPFixtureCompletion(t, summary, done)
	})

	t.Run("legacy_text_oversize_fails_atomically", func(t *testing.T) {
		port, done := udpHexLoopbackServer(t, []string{"ping"}, []string{"hello"}, false)
		_, summary := runUDPRunnerFixture(t, port, "udp-legacy-text-oversize", `
local ok, err = pcall(sirius.call, "udp.exchange", "ping", 4)
assert(not ok and string.find(tostring(err), "reply exceeds 4 bytes", 1, true) ~= nil)
return {verdict = "unknown"}
`)
		requireUDPFixtureCompletion(t, summary, done)
	})
}
