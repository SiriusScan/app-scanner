package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func mysqlGreetingCatalog(t *testing.T) (*scribe.Catalog, scribe.Module) {
	t.Helper()
	root := os.Getenv("MYSQL_GREETING_SCRIPTS")
	if root == "" {
		t.Skip("set MYSQL_GREETING_SCRIPTS to the checkout registering mysql-greeting")
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("mysql-greeting")
	if !ok || module.EnabledByDefault {
		t.Fatal("expected an explicitly selectable mysql-greeting module")
	}
	return catalog, module
}

func TestMySQLGreetingCalendar(t *testing.T) {
	_, module := mysqlGreetingCatalog(t)
	for _, tc := range []struct {
		name, version, timestamp, outcome, date string
	}{
		{"Oracle before transition", "8.0.46-commercial", "2026-04-20T23:59:59Z", "not_matched", ""},
		{"Oracle transition", "8.0.46-commercial", "2026-04-21T00:00:00Z", "matched", "2026-04-21"},
		{"Oracle innovation", "26.7.1-community", "2026-10-20T00:00:00Z", "matched", "2026-10-20"},
		{"Oracle unknown patch", "26.7.2-community", "2026-10-20T00:00:00Z", "inconclusive", ""},
		{"MariaDB compatibility train", "5.5.5-10.6.28-MariaDB-log", "2026-07-06T00:00:00Z", "matched", "2026-07-06"},
		{"MariaDB rolling transition", "12.1.2-MariaDB", "2026-02-12T00:00:00Z", "matched", "2026-02-12"},
		{"MariaDB LTS", "12.3.2-MariaDB", "2026-05-28T00:00:00Z", "not_matched", ""},
		{"MariaDB preview", "12.2.1-MariaDB", "2026-06-01T00:00:00Z", "inconclusive", ""},
		{"MariaDB distro variant", "5.5.5-10.6.28-MariaDB-0ubuntu0.22.04.1", "2026-07-06T00:00:00Z", "inconclusive", ""},
		{"unknown product", "8.0.46", "2026-11-01T00:00:00Z", "inconclusive", ""},
		{"unknown fork", "8.0.46-Percona", "2026-11-01T00:00:00Z", "inconclusive", ""},
		{"hidden version", "MariaDB", "2026-11-01T00:00:00Z", "inconclusive", ""},
		{"Oracle ended, last day of 2026", "8.0.46-commercial", "2026-12-31T23:59:59Z", "matched", "2026-04-21"},
		{"Oracle ended, first day of 2027", "8.0.46-commercial", "2027-01-01T00:00:00Z", "matched", "2026-04-21"},
		{"MariaDB ended, mid 2027", "5.5.5-10.6.28-MariaDB", "2027-06-01T00:00:00Z", "matched", "2026-07-06"},
		{"MariaDB ended, years later", "5.5.5-10.6.28-MariaDB", "2037-12-31T23:59:59Z", "matched", "2026-07-06"},
		{"absent clock", "5.7.44-commercial", "", "inconclusive", ""},
		{"out of calendar clock", "5.7.44-commercial", "2038-01-01T00:00:00Z", "inconclusive", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			runtime, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
				"tcp.exchange": func(_ context.Context, _ sdk.Target, args []any) (any, error) {
					calls++
					if len(args) != 2 || args[0] != "" || args[1].(map[string]any)["frame"] != "mysql_greeting" {
						t.Fatalf("host arguments = %#v", args)
					}
					return map[string]any{"server_version": tc.version, "observed_at": tc.timestamp}, nil
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			out, err := runtime.Execute(context.Background(), sdk.Task{
				Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Protocol: "tcp", Port: 3306, Service: "mysql",
					Product: "MySQL", Version: "5.7.44-commercial"},
				Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source,
					Args: map[string]any{"observed_at": "2026-12-11T00:00:00Z", "server_version": "5.7.44-commercial"}},
			})
			if err != nil || calls != 1 || out.Verdict != sdk.Unknown {
				t.Fatalf("calls=%d output=%+v err=%v", calls, out, err)
			}
			if got := out.Data.(map[string]any)["outcome"]; got != tc.outcome {
				t.Fatalf("outcome=%v want=%q data=%#v", got, tc.outcome, out.Data)
			}
			if tc.date == "" && len(out.Findings) != 0 || tc.date != "" &&
				(len(out.Findings) != 1 || out.Findings[0].Metadata["end_of_support_date"] != tc.date) {
				t.Fatalf("findings = %+v", out.Findings)
			}
		})
	}
}

func TestMySQLGreetingSourceAndAdmission(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	catalog, _ := mysqlGreetingCatalog(t)
	runner := newFixedClockRunner(t, catalog, scribe.CapTCPExchange, lifecycleTestClock)

	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		submitted <- request
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	ctx := context.Background()
	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "a", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	defaultPlan := admit(t, Template{}, sm.scribeResolver())
	if slices.Contains(defaultPlan.scribeSelection, "mysql-greeting") {
		t.Fatalf("module unexpectedly selected by default: %+v", defaultPlan.scribeSelection)
	}
	plan := admit(t, Template{EnabledScripts: []string{"scribe:mysql-greeting"}}, sm.scribeResolver())
	if !slices.Equal(plan.scribeSelection, []string{"mysql-greeting"}) || len(plan.scriptSelection) != 0 {
		t.Fatalf("selection=%v nse=%v", plan.scribeSelection, plan.scriptSelection)
	}
	sm.scribeSelection = plan.scribeSelection

	type wireCase struct {
		version, plugin, expected string
		authLength                int
		livePort                  string
	}
	cases := []wireCase{
		{"5.7.44-commercial", "mysql_native_password", "MYSQL-SERVER-EOL", 21, ""},
		{"5.5.5-10.6.28-MariaDB", "mysql_native_password", "MARIADB-SERVER-EOL", 20, ""},
		{"8.4.13-community", "caching_sha2_password", "", 21, ""},
		{"8.0.46", "caching_sha2_password", "", 21, ""},
	}
	if port := os.Getenv("MYSQL_GREETING_LIVE_MARIADB_PORT"); port != "" {
		cases = append(cases, wireCase{version: "live MariaDB 10.6", expected: "MARIADB-SERVER-EOL", livePort: port})
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp",
				State: "open", ServiceName: "mysql", ServiceProduct: "Unrelated", ServiceVersion: "5.5.63-community"}}}
			reports := inventoryReportTally{}
			sm.forHostPorts("").runScribePhase(ctx, host.IP, host,
				[]nmap.PortDetail{{Port: port, Protocol: "tcp", Tunnel: "ssl"}}, nil, &reports)
			_ = listener.SetDeadline(time.Now().Add(20 * time.Millisecond))
			if conn, err := listener.Accept(); err == nil {
				conn.Close()
				t.Fatal("TLS-wrapped endpoint received a connection")
			}

			_ = listener.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				if tc.livePort == "" {
					if _, err := conn.Write(mysqlTestGreeting(tc.version, tc.plugin, tc.authLength)); err != nil {
						done <- err
						return
					}
				} else {
					server, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", tc.livePort), 2*time.Second)
					if err != nil {
						done <- err
						return
					}
					copied := make(chan struct{})
					go func() {
						_, _ = io.Copy(conn, io.LimitReader(server, 1028))
						close(copied)
					}()
					defer func() {
						server.Close()
						<-copied
					}()
				}
				var sent [1]byte
				if n, err := conn.Read(sent[:]); n != 0 || err != io.EOF {
					done <- fmt.Errorf("expected EOF with zero client bytes, got %d bytes and %v", n, err)
					return
				}
				done <- nil
			}()
			sm.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			select {
			case req := <-submitted:
				if tc.expected == "" || req.Source.Name != "scribe" || len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
					t.Fatalf("unexpected source payload: %+v", req)
				}
				rec := req.Host.Vulnerabilities[0]
				meta := rec.Metadata["finding_metadata"].(map[string]any)
				if rec.VID != "SCRIBE-MYSQL-GREETING-"+tc.expected || rec.CVEID != "" ||
					rec.Metadata["port"] != float64(port) || meta["catalog_condition_id"] != rec.VID ||
					meta["source_kind"] != "mysql_protocol_v10_greeting" || meta["evidence_class"] != "lifecycle" ||
					meta["evaluated_at"] != lifecycleTestClock ||
					meta["end_of_support_reached"] != true || meta["deployment_support_verified"] != false {
					t.Fatalf("record = %+v", rec)
				}
			default:
				if tc.expected != "" {
					t.Fatal("missing source record")
				}
			}
		})
	}
}

func mysqlTestGreeting(version, plugin string, authLength int) []byte {
	payload := append([]byte{10}, []byte(version+"\x00")...)
	fixed := make([]byte, 31)
	copy(fixed[4:], "abcdefgh")
	fixed[14] = 0x82
	fixed[15] = 0x21
	fixed[16] = 0x02
	fixed[18] = 0x08
	fixed[20] = byte(authLength)
	payload = append(payload, fixed...)
	challenge := bytes.Repeat([]byte{'z'}, authLength-8)
	if authLength == 21 {
		challenge[len(challenge)-1] = 0
	}
	payload = append(payload, challenge...)
	payload = append(payload, []byte(plugin+"\x00")...)
	return append([]byte{byte(len(payload)), 0, 0, 0}, payload...)
}
