package scribe

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func helloFixture(product, version string) string {
	return fmt.Sprintf("%%7\r\n$6\r\nserver\r\n$%d\r\n%s\r\n$7\r\nversion\r\n$%d\r\n%s\r\n",
		len(product), product, len(version), version) +
		"$5\r\nproto\r\n:3\r\n$2\r\nid\r\n:1\r\n$4\r\nmode\r\n$10\r\nstandalone\r\n" +
		"$4\r\nrole\r\n$6\r\nmaster\r\n$7\r\nmodules\r\n*1\r\n%1\r\n$4\r\nargs\r\n*1\r\n$7\r\nprivate\r\n"
}

func TestRedisHelloWire(t *testing.T) {
	const command = "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"
	valid := helloFixture("redis", "7.0.15")
	for _, tc := range []struct {
		name, reply string
		want        bool
	}{
		{"fragmented", valid, true},
		{"replica with slave role", strings.Replace(valid, "$6\r\nmaster\r\n", "$5\r\nslave\r\n", 1), true},
		{"auth required", "-NOAUTH Authentication required.\r\n", false},
		{"duplicate declaration", strings.Replace(valid, "$4\r\nrole\r\n", "$6\r\nserver\r\n", 1), false},
		{"incomplete", valid[:len(valid)-1], false},
		{"oversize reply", strings.Replace(valid, "$7\r\nprivate\r\n", "$65536\r\n"+strings.Repeat("x", 65536)+"\r\n", 1), false},
		{"excess nesting", strings.Replace(valid, "$7\r\nprivate\r\n", strings.Repeat("*1\r\n", 10)+":0\r\n", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			request := make(chan string, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					request <- err.Error()
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				got := make([]byte, len(command))
				if _, err := io.ReadFull(conn, got); err != nil {
					request <- err.Error()
					return
				}
				// Keep the positive connection open until the scanner closes it.
				if tc.want {
					for i := range len(tc.reply) {
						if _, err := io.WriteString(conn, tc.reply[i:i+1]); err != nil {
							request <- err.Error()
							return
						}
					}
					extra, _ := io.ReadAll(conn)
					got = append(got, extra...)
				} else {
					_, _ = io.WriteString(conn, tc.reply)
				}
				request <- string(got)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			response, err := TCPExchange(ctx, sdk.Target{Host: "127.0.0.1", Protocol: "tcp",
				Port: uint16(listener.Addr().(*net.TCPAddr).Port)}, []any{map[string]any{"frame": "redis_hello"}})
			if got := <-request; got != command {
				t.Fatalf("request = %q", got)
			}
			if (err == nil) != tc.want {
				t.Fatalf("response=%#v err=%v", response, err)
			}
			if tc.want {
				reply := response.(map[string]any)
				if reply["server"] != "redis" || reply["version"] != "7.0.15" ||
					reply["standard_fields"] != true || len(reply) != 4 {
					t.Fatalf("unexpected HELLO evidence %#v", reply)
				}
				if _, err := time.Parse(time.RFC3339, reply["observed_at"].(string)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func redisHelloCatalog(t *testing.T) (*Catalog, Module) {
	t.Helper()
	root := os.Getenv("REDIS_HELLO_SCRIPTS")
	if root == "" {
		t.Skip("set REDIS_HELLO_SCRIPTS to the registered scripts checkout")
	}
	catalog := NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("published-server-info")
	if !ok || module.EnabledByDefault {
		t.Fatal("expected an opt-in published-server-info module")
	}
	return catalog, module
}

func TestRedisHelloRegisteredModule(t *testing.T) {
	_, module := redisHelloCatalog(t)
	const asOf = "2026-08-18T03:15:58Z"
	const implausible = "2038-01-01T00:00:00Z"
	for _, tc := range []struct {
		name, product, version, at string
		port                       uint16
		standard, match            bool
	}{
		{"Redis 6.0", "redis", "6.0.20", asOf, 6379, true, true},
		{"Redis 7.0", "redis", "7.0.15", asOf, 6379, true, true},
		{"Redis 8.0", "redis", "8.0.6", asOf, 6379, true, true},
		{"pre-snapshot", "redis", "8.0.6", "2026-08-18T03:15:57Z", 6379, true, false},
		{"ended, first day of 2027", "redis", "8.0.6", "2027-01-01T00:00:00Z", 6379, true, true},
		{"ended, mid 2027", "redis", "8.0.6", "2027-06-01T00:00:00Z", 6379, true, true},
		{"ended, years later", "redis", "8.0.6", "2037-12-31T23:59:59Z", 6379, true, true},
		{"implausible clock", "redis", "8.0.6", implausible, 6379, true, false},
		{"extended 6.2", "redis", "6.2.21", asOf, 6379, true, false},
		{"extended 7.2", "redis", "7.2.4", asOf, 6379, true, false},
		{"supported 7.4", "redis", "7.4.6", asOf, 6379, true, false},
		{"Valkey", "valkey", "7.0.15", asOf, 6379, true, false},
		{"other product", "keydb", "6.0.20", asOf, 6379, true, false},
		{"compatible Redis shape", "redis", "7.0.15", asOf, 6379, true, true},
		{"extension", "redis", "7.0.15", asOf, 6379, false, false},
		{"package suffix", "redis", "7.0.15-debian", asOf, 6379, true, false},
		{"unreleased patch", "redis", "7.0.99", asOf, 6379, true, false},
		{"different port", "redis", "7.0.15", asOf, 6380, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			runtime, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
				CapTCPExchange: func(_ context.Context, target sdk.Target, args []any) (any, error) {
					calls++
					if target.Port != 6379 || len(args) != 1 || args[0].(map[string]any)["frame"] != "redis_hello" {
						t.Fatalf("unexpected exchange target=%#v args=%#v", target, args)
					}
					return map[string]any{"server": tc.product, "version": tc.version,
						"observed_at": tc.at, "standard_fields": tc.standard}, nil
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			out, err := runtime.Execute(context.Background(), sdk.Task{
				Target: sdk.Target{Host: "127.0.0.1", Port: tc.port, Protocol: "tcp", State: "open", Service: "redis",
					Product: "Redis", Version: "7.0.15"},
				Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source},
			})
			if err != nil || (calls == 1) != (tc.port == 6379) || (len(out.Findings) == 1) != tc.match {
				t.Fatalf("calls=%d output=%+v err=%v", calls, out, err)
			}
			if tc.at == implausible {
				if reason := out.Data.(map[string]any)["reason"]; reason != "unsupported_clock" {
					t.Fatalf("reason=%v, want unsupported_clock", reason)
				}
			}
			if tc.match {
				meta := out.Findings[0].Metadata
				if meta["catalog_condition_id"] != "SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL" ||
					meta["running_product_verified"] != false || meta["deployment_support_verified"] != false ||
					meta["upstream_unsupported_by"] != asOf || meta["release"] != tc.version {
					t.Fatalf("unexpected evidence %#v", meta)
				}
			}
		})
	}
}

func TestRedisHelloLive(t *testing.T) {
	variant := os.Getenv("REDIS_HELLO_LIVE")
	if variant == "" {
		t.Skip("set REDIS_HELLO_LIVE for a loopback daemon on port 6379")
	}
	catalog, _ := redisHelloCatalog(t)
	runner, err := NewRunner(catalog, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	port := PortFact{Port: 6379, Protocol: "tcp", State: "open", Service: "redis"}
	facts := HostFacts{IP: "127.0.0.1", Ports: []PortFact{port}}
	if variant == "valkey" || variant == "valkey-compat" {
		wantServer := "valkey"
		if variant == "valkey-compat" {
			wantServer = "redis"
		}
		reply, err := TCPExchange(context.Background(),
			sdk.Target{Host: facts.IP, Protocol: port.Protocol, Port: uint16(port.Port)},
			[]any{map[string]any{"frame": "redis_hello"}})
		if err != nil || reply.(map[string]any)["server"] != wantServer ||
			(variant == "valkey-compat" && reply.(map[string]any)["version"] != "7.2.4") {
			t.Fatalf("unexpected live declaration: %#v, err=%v", reply, err)
		}
	} else if variant != "redis" {
		t.Fatalf("unexpected live fixture variant %q", variant)
	}
	records, summary, err := runner.RunForHost(context.Background(), facts, Selection{IDs: []string{"published-server-info"}})
	if err != nil || summary.Completed != 1 || summary.Failed != 0 {
		t.Fatalf("summary=%+v err=%v", summary, err)
	}
	if variant == "redis" {
		if len(records) != 1 || records[0].VID != "SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL" {
			t.Fatalf("unexpected Redis records: %+v", records)
		}
		meta := records[0].Metadata["finding_metadata"].(map[string]any)
		if meta["release"] != "7.0.15" || meta["running_product_verified"] != false {
			t.Fatalf("unexpected Redis evidence: %+v", meta)
		}
	} else if len(records) != 0 {
		t.Fatalf("unexpected Valkey records: %+v", records)
	}
}
