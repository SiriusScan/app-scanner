package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

// Run with SCRIBE_AMQP_CATALOG pointing at the sirius-scripts checkout that
// contains amqp-negotiation. Use the published module and manifest as a pair.
func TestAMQPNegotiationCatalogProfile(t *testing.T) {
	root := os.Getenv("SCRIBE_AMQP_CATALOG")
	if root == "" {
		t.Skip("set SCRIBE_AMQP_CATALOG to the AMQP scripts checkout")
	}
	ctx := context.Background()
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	module, found := catalog.Lookup("amqp-negotiation")
	if !found || module.EnabledByDefault {
		t.Fatalf("module found=%v default=%v", found, module.EnabledByDefault)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const policy = `{"amqp-negotiation":{"policy_id":"broker-policy","require_transport_protection":true}}`
	const forged = `{"amqp-negotiation":{"policy_id":"broker-policy","require_transport_protection":true,"transport_encrypted":false}}`
	resolver := &scribeRuntime{catalog: catalog, runner: runner}
	for _, tc := range []struct {
		name, service, policy, mechanisms string
		truncate, finding, rejected       bool
		connections                       int
	}{
		{name: "plaintext advertisement", service: "amqp", policy: policy, mechanisms: "AMQPLAIN PLAIN", finding: true, connections: 1},
		{name: "mechanism substring", service: "amqp", policy: policy, mechanisms: "AMQPLAIN", connections: 1},
		{name: "incomplete greeting", service: "amqp", policy: policy, mechanisms: "PLAIN", truncate: true, connections: 1},
		{name: "missing broker role", policy: policy},
		{name: "missing policy", service: "amqp", policy: "{}"},
		{name: "forged evidence", service: "amqp", policy: forged, rejected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var profile Template
			settings := tc.policy
			if settings == "" {
				settings = policy
			}
			input := `{"enabled_scripts":["scribe:amqp-negotiation"],"scribe_policy_args":` + settings + "}"
			if err := json.Unmarshal([]byte(input), &profile); err != nil {
				t.Fatal(err)
			}
			if tc.rejected {
				profile.ScanOptions.ScanTypes = []string{"vulnerability"}
				profile.Type = CustomTemplate
				profile.ID = "profile"
				_, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "profile"},
					func(context.Context, string) (*Template, error) { return &profile, nil }, resolver, nil)
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("admit forged transport evidence: got %v", err)
				}
				return
			}
			plan := admit(t, profile, resolver)
			if !reflect.DeepEqual(plan.scribeSelection, []string{"amqp-negotiation"}) {
				t.Fatalf("unexpected plan: %+v", plan)
			}
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			served := make(chan error, 1)
			if tc.connections == 1 {
				frame := amqpStartFrame(tc.mechanisms)
				if tc.truncate {
					frame = frame[:len(frame)-1]
				}
				go func() { served <- serveAMQPGreeting(listener, frame) }()
			}

			port := listener.Addr().(*net.TCPAddr).Port
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{
				Number: port, State: "open", Protocol: "tcp", ServiceName: tc.service,
			}}}
			records, summary, err := runner.RunForHost(ctx, scribeHostFacts(host.IP, host, nil, nil),
				scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil || summary.Completed != 1 || (len(records) == 1) != tc.finding || len(records) > 1 {
				t.Fatalf("results=%+v summary=%+v err=%v", records, summary, err)
			}
			if tc.connections == 1 {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
			}
			if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if extra, err := listener.AcceptTCP(); err == nil {
				extra.Close()
				t.Fatal("unexpected additional AMQP connection")
			} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
				t.Fatal(err)
			}
			if !tc.finding {
				return
			}

			record := records[0]
			if record.VID != "SCRIBE-AMQP-NEGOTIATION-PLAIN" {
				t.Fatalf("mapped ID = %q", record.VID)
			}
			want := map[string]any{
				"protocol_version": "0-9-1", "transport_encrypted": false,
				"offered_mechanisms": []any{"AMQPLAIN", "PLAIN"}, "observation_complete": true,
				"policy_id": "broker-policy", "prerequisite_met": true, "impact_demonstrated": false,
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
				t.Fatalf("finding metadata = %#v, want %#v", got, want)
			}
		})
	}
}

func amqpStartFrame(mechanisms string) []byte {
	payload := []byte("\x00\x0a\x00\x0a\x00\x09\x00\x00\x00\x00")
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(mechanisms)))
	payload = append(payload, mechanisms...)
	payload = append(payload, "\x00\x00\x00\x05en_US"...)
	header := binary.BigEndian.AppendUint32([]byte{1, 0, 0}, uint32(len(payload)))
	return append(append(header, payload...), 0xce)
}

func serveAMQPGreeting(listener *net.TCPListener, frame []byte) error {
	if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	var request [8]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil {
		return err
	}
	if !bytes.Equal(request[:], []byte("AMQP\x00\x00\x09\x01")) {
		return fmt.Errorf("unexpected protocol header %x", request)
	}
	if _, err := conn.Write(frame); err != nil {
		return err
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	var response [1]byte
	if _, err := conn.Read(response[:]); err != io.EOF {
		return fmt.Errorf("expected EOF before SASL response, read error %v", err)
	}
	return nil
}
