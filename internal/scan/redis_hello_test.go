package scan

import (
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
	"github.com/SiriusScan/go-api/sirius"
)

func TestRedisHelloSourceSubmission(t *testing.T) {
	root := os.Getenv("REDIS_HELLO_SCRIPTS")
	if root == "" {
		t.Skip("set REDIS_HELLO_SCRIPTS to the registered scripts checkout")
	}
	// The fixture exercises a historical policy snapshot through the real
	// scanner clock. The controlled-clock module tests cover either boundary.
	now := time.Now().UTC().Format(time.RFC3339)
	if now < "2026-08-18T03:15:58Z" || now >= "2027-01-01T00:00:00Z" {
		t.Skip("scanner clock is outside the positive fixture's policy snapshot window")
	}
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	ctx := context.Background()
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	submitted := make(chan []byte, 2)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/host/with-source" {
			http.Error(w, "unexpected scanner request", http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		submitted <- raw
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "a", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	const moduleID = "published-server-info"
	if plan := admit(t, Template{}, manager.scribeResolver()); slices.Contains(plan.scribeSelection, moduleID) {
		t.Fatal("published-server-info was selected by default")
	}
	plan := admit(t, Template{EnabledScripts: []string{"scribe:" + moduleID}}, manager.scribeResolver())
	if !slices.Equal(plan.scribeSelection, []string{moduleID}) || len(plan.scriptSelection) != 0 {
		t.Fatalf("selection=%v nse=%v", plan.scribeSelection, plan.scriptSelection)
	}
	manager.scribeSelection = plan.scribeSelection

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6379})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{
		Number: 6379, Protocol: "tcp", State: "open", ServiceName: "redis",
		ServiceProduct: "Redis", ServiceVersion: "7.0.15",
	}}}
	const command = "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"
	const expectedVID = "SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL"
	for _, tc := range []struct {
		name, version string
		wantFinding   bool
	}{
		{"ended upstream Redis", "7.0.15", true},
		{"Valkey compatibility declaration", "7.2.4", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					done <- err
					return
				}
				got := make([]byte, len(command))
				if _, err := io.ReadFull(conn, got); err != nil || string(got) != command {
					done <- fmt.Errorf("request=%q, read error=%v", got, err)
					return
				}
				_, err = fmt.Fprintf(conn, "%%7\r\n$6\r\nserver\r\n$5\r\nredis\r\n$7\r\nversion\r\n$%d\r\n%s\r\n"+
					"$5\r\nproto\r\n:3\r\n$2\r\nid\r\n:1\r\n$4\r\nmode\r\n$10\r\nstandalone\r\n"+
					"$4\r\nrole\r\n$6\r\nmaster\r\n$7\r\nmodules\r\n*0\r\n", len(tc.version), tc.version)
				if err != nil {
					done <- err
					return
				}
				var extra [1]byte
				if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
					done <- fmt.Errorf("expected client EOF after HELLO, got %d bytes and %v", n, err)
					return
				}
				done <- nil
			}()
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if err := <-done; err != nil {
				t.Fatal(err)
			}

			select {
			case raw := <-submitted:
				var request SourcedHostRequest
				if err := json.Unmarshal(raw, &request); err != nil {
					t.Fatal(err)
				}
				if !tc.wantFinding || request.Host.IP != host.IP || request.Source.Name != "scribe" ||
					len(request.Host.Ports) != 0 || len(request.Host.Vulnerabilities) != 1 {
					t.Fatalf("unexpected source request: %s", raw)
				}
				record := request.Host.Vulnerabilities[0]
				meta, _ := record.Metadata["finding_metadata"].(map[string]any)
				if record.VID != expectedVID || record.CVEID != "" || record.Metadata["port"] != float64(6379) ||
					meta["catalog_condition_id"] != expectedVID || meta["schema_version"] != float64(1) ||
					meta["source_kind"] != "redis_hello_resp3" || meta["evidence_class"] != "lifecycle" ||
					meta["decision_scope"] != "declared_product_upstream_lifecycle" ||
					meta["declared_product"] != "redis" || meta["release"] != tc.version ||
					meta["upstream_unsupported_by"] != "2026-08-18T03:15:58Z" || meta["end_of_support_reached"] != true ||
					meta["running_product_verified"] != false || meta["deployment_support_verified"] != false {
					t.Fatalf("unexpected serialized record: %s", raw)
				}
				observedAt, _ := meta["evaluated_at"].(string)
				if _, err := time.Parse(time.RFC3339, observedAt); err != nil {
					t.Fatalf("invalid observation timestamp %q: %v", observedAt, err)
				}
				t.Logf("Scribe source payload %s", raw)
			default:
				if tc.wantFinding {
					t.Fatal("missing source request")
				}
			}
		})
	}
}
