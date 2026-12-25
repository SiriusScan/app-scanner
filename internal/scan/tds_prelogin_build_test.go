package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tdscap"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func tdsPreloginCatalog(t *testing.T) (*scribe.Catalog, scribe.Module) {
	t.Helper()
	root := os.Getenv("TDS_PRELOGIN_SCRIPTS")
	if root == "" {
		t.Skip("set TDS_PRELOGIN_SCRIPTS to the checkout registering tds-prelogin-build")
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("tds-prelogin-build")
	if !ok || module.EnabledByDefault {
		t.Fatal("expected an explicitly selectable tds-prelogin-build module")
	}
	return catalog, module
}

func makeTDSPreloginWire(major, minor uint8, build, subbuild uint16, encryption uint8, extraOpts ...struct {
	token uint8
	data  []byte
}) []byte {
	type opt struct {
		token uint8
		data  []byte
	}
	ver := make([]byte, 6)
	ver[0] = major
	ver[1] = minor
	binary.BigEndian.PutUint16(ver[2:4], build)
	binary.LittleEndian.PutUint16(ver[4:6], subbuild)

	opts := []opt{
		{0x00, ver},
		{0x01, []byte{encryption}},
		{0x02, []byte{0x00}},
		{0x03, nil},
		{0x04, []byte{0x00}},
	}
	for _, e := range extraOpts {
		opts = append(opts, opt{e.token, e.data})
	}
	dirLen := len(opts)*5 + 1
	offset := dirLen
	var dir, data []byte
	for _, o := range opts {
		dir = append(dir, o.token)
		dir = binary.BigEndian.AppendUint16(dir, uint16(offset))
		dir = binary.BigEndian.AppendUint16(dir, uint16(len(o.data)))
		data = append(data, o.data...)
		offset += len(o.data)
	}
	dir = append(dir, 0xFF)
	payload := append(dir, data...)
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 0x04
	pkt[1] = 0x01
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[6] = 0x01
	copy(pkt[8:], payload)
	return pkt
}

func TestTDSPreloginBuildCalendarAndGuards(t *testing.T) {
	_, module := tdsPreloginCatalog(t)

	type calendarCase struct {
		name               string
		host               string
		reply              map[string]any
		wantCalls          int
		wantOutcome        string
		wantReason         string
		wantFinding        bool
		wantEndDate        string
		wantSupportTier    string
		wantESUAvailable   bool
		wantESUActive      bool
		wantLifecyclePhase string
		checkObsESU        bool
	}

	reply := func(major, minor, build int64, observedAt string) map[string]any {
		return map[string]any{
			"observation_complete": true,
			"transport_encrypted":  false,
			"observed_at":          observedAt,
			"major":                major,
			"minor":                minor,
			"build":                build,
			"subbuild":             int64(0),
			"version":              fmt.Sprintf("%d.%d.%d", major, minor, build),
			"encryption_mode":      "encrypt_req",
			"encryption_code":      int64(3),
			"instance_validity":    int64(0),
			"mars":                 false,
		}
	}

	cases := []calendarCase{
		{
			name:               "SQL Server 2016 SP3 13.0.6300 during ordinary Extended Support (before ESU start)",
			reply:              reply(13, 0, 6300, "2025-01-15T12:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "extended_support_active",
			wantLifecyclePhase: "extended_support",
			wantESUAvailable:   true,
			wantESUActive:      false,
			checkObsESU:        true,
		},
		{
			name:               "SQL Server 2016 SP3 13.0.6300 final second of Extended Support (before ESU start)",
			reply:              reply(13, 0, 6300, "2026-07-15T06:59:59Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "extended_support_active",
			wantLifecyclePhase: "extended_support",
			wantESUAvailable:   true,
			wantESUActive:      false,
			checkObsESU:        true,
		},
		{
			name:               "SQL Server 2016 SP3 13.0.6300 exact ESU start (first second past Extended Support)",
			reply:              reply(13, 0, 6300, "2026-07-15T07:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2026-07-14",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:        "SQL Server 2016 SP3 13.0.6500 observed before build publication date (2026-07-14)",
			reply:       reply(13, 0, 6500, "2026-07-13T23:59:59Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "observation_precedes_build_publication",
		},
		{
			name:               "SQL Server 2016 SP3 13.0.6500 on publication day (Extended Support active, ESU not active)",
			reply:              reply(13, 0, 6500, "2026-07-14T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "extended_support_active",
			wantLifecyclePhase: "extended_support",
			wantESUAvailable:   true,
			wantESUActive:      false,
			checkObsESU:        true,
		},
		{
			name:        "SQL Server 2016 SP3 13.0.6460 observed before build publication date (2025-07-08)",
			reply:       reply(13, 0, 6460, "2025-07-07T23:59:59Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "observation_precedes_build_publication",
		},
		{
			name:               "SQL Server 2016 SP3 13.0.6500 first second past Extended Support",
			reply:              reply(13, 0, 6500, "2026-07-15T07:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2026-07-14",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2016 SP3 ACP past Extended Support",
			reply:              reply(13, 0, 7095, "2026-12-11T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2026-07-14",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2016 SP2 superseded service pack has no ESU",
			reply:              reply(13, 0, 5893, "2026-12-11T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2022-10-11",
			wantSupportTier:    "microsoft_fixed_lifecycle_service_pack",
			wantESUAvailable:   false,
			wantESUActive:      false,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2014 SP3 12.0.6024 before ESU start (Extended Support active)",
			reply:              reply(12, 0, 6024, "2024-07-10T06:59:59Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "extended_support_active",
			wantLifecyclePhase: "extended_support",
			wantESUAvailable:   true,
			wantESUActive:      false,
			checkObsESU:        true,
		},
		{
			name:               "SQL Server 2014 SP3 12.0.6024 on ESU start",
			reply:              reply(12, 0, 6024, "2024-07-10T07:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2024-07-09",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2014 SP3 12.0.6449 past Extended Support with active paid ESU",
			reply:              reply(12, 0, 6449, "2026-12-11T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2024-07-09",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2012 SP4 11.0.7001 final second of ESU Year 3 (ESU active)",
			reply:              reply(11, 0, 7001, "2025-07-09T06:59:59Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2022-07-12",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2012 SP4 11.0.7001 first second after ESU Year 3 ended",
			reply:              reply(11, 0, 7001, "2025-07-09T07:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2022-07-12",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      false,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2017 in Extended Support (Mainstream ended)",
			reply:              reply(14, 0, 3580, "2026-12-11T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "extended_support_active",
			wantLifecyclePhase: "extended_support",
		},
		{
			name:               "SQL Server 2019 in Extended Support (Mainstream ended)",
			reply:              reply(15, 0, 4520, "2026-12-11T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "extended_support_active",
			wantLifecyclePhase: "extended_support",
		},
		{
			name:               "SQL Server 2022 in Mainstream Support",
			reply:              reply(16, 0, 4335, "2026-12-11T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "mainstream_support_active",
			wantLifecyclePhase: "mainstream_support",
		},
		{
			name:               "SQL Server 2025 in Mainstream Support",
			reply:              reply(17, 0, 5075, "2026-12-11T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "not_matched",
			wantReason:         "mainstream_support_active",
			wantLifecyclePhase: "mainstream_support",
		},
		{
			name:        "Unlisted gap build 13.0.6301 inside SQL Server 2016 SP3 range yields inconclusive",
			reply:       reply(13, 0, 6301, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "build_outside_published_catalog",
		},
		{
			name:        "Unlisted gap build 13.0.7001 inside SQL Server 2016 SP3 ACP range yields inconclusive",
			reply:       reply(13, 0, 7001, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "build_outside_published_catalog",
		},
		{
			name:        "Unlisted gap build 12.0.6025 inside SQL Server 2014 SP3 range yields inconclusive",
			reply:       reply(12, 0, 6025, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "build_outside_published_catalog",
		},
		{
			name:        "Unlisted gap build 11.0.7002 inside SQL Server 2012 SP4 range yields inconclusive",
			reply:       reply(11, 0, 7002, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "build_outside_published_catalog",
		},
		{
			name:        "Ambiguous catalog track 13.0.4202 yields inconclusive",
			reply:       reply(13, 0, 4202, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "ambiguous_track_in_catalog",
		},
		{
			name:        "Ambiguous catalog track 10.50.2550 yields inconclusive",
			reply:       reply(10, 50, 2550, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "ambiguous_track_in_catalog",
		},
		{
			name:        "Ambiguous catalog track 9.0.3077 yields inconclusive",
			reply:       reply(9, 0, 3077, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "ambiguous_track_in_catalog",
		},
		{
			name:        "Uncorroborated SQL Server 2000 8.0.2039 yields inconclusive",
			reply:       reply(8, 0, 2039, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "build_outside_published_catalog",
		},
		{
			name:        "Azure SQL Database / Managed Instance 12.0.2000 collision",
			reply:       reply(12, 0, 2000, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "azure_sql_managed_version_collision",
		},
		{
			name:        "Azure SQL Edge / Babelfish 15.0.2000 collision",
			reply:       reply(15, 0, 2000, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "azure_sql_edge_or_proxy_version_collision",
		},
		{
			name: "FEDAUTHREQUIRED indicator yields inconclusive",
			reply: func() map[string]any {
				r := reply(13, 0, 6500, "2026-12-11T00:00:00Z")
				r["fedauth_token_present"] = true
				r["fedauth_required"] = true
				return r
			}(),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "federated_auth_managed_service_indicator",
		},
		{
			name: "Non-zero US_SUBBUILD yields inconclusive",
			reply: func() map[string]any {
				r := reply(13, 0, 6500, "2026-12-11T00:00:00Z")
				r["subbuild"] = int64(2)
				return r
			}(),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "non_zero_subbuild",
		},
		{
			name: "Unknown PRELOGIN option yields inconclusive",
			reply: func() map[string]any {
				r := reply(13, 0, 6500, "2026-12-11T00:00:00Z")
				r["unknown_token_count"] = int64(1)
				return r
			}(),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "unrecognized_prelogin_option",
		},
		{
			name: "Direct TLS TDS 8.0 with pre-2022 build yields inconclusive",
			reply: func() map[string]any {
				r := reply(13, 0, 6500, "2026-12-11T00:00:00Z")
				r["transport_encrypted"] = true
				return r
			}(),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "prelogin_over_tls_inconsistent_with_release",
		},
		{
			name:        "Unpublished synthetic proxy build yields inconclusive",
			reply:       reply(13, 0, 9999, "2026-12-11T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "build_outside_published_catalog",
		},
		{
			name:        "Managed Azure SQL hostname excluded with zero requests",
			host:        "prod-db.database.windows.net",
			reply:       reply(12, 0, 6449, "2026-12-11T00:00:00Z"),
			wantCalls:   0,
			wantOutcome: "inconclusive",
			wantReason:  "managed_cloud_endpoint_excluded",
		},
		{
			name:               "SQL Server 2016 SP3 stays matched on 2027-01-01",
			reply:              reply(13, 0, 6500, "2027-01-01T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2026-07-14",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2016 SP3 stays matched on 2027-06-01",
			reply:              reply(13, 0, 6500, "2027-06-01T00:00:00Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2026-07-14",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      true,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:               "SQL Server 2016 SP3 stays matched after its ESU program",
			reply:              reply(13, 0, 6500, "2037-12-31T23:59:59Z"),
			wantCalls:          1,
			wantOutcome:        "matched",
			wantReason:         "upstream_end_of_support_reached",
			wantFinding:        true,
			wantEndDate:        "2026-07-14",
			wantSupportTier:    "microsoft_fixed_lifecycle_extended_support",
			wantESUAvailable:   true,
			wantESUActive:      false,
			wantLifecyclePhase: "end_of_support",
		},
		{
			name:        "Implausible clock yields inconclusive",
			reply:       reply(13, 0, 6500, "2038-01-01T00:00:00Z"),
			wantCalls:   1,
			wantOutcome: "inconclusive",
			wantReason:  "unsupported_clock",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			runtime, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
				"tds.prelogin": func(_ context.Context, _ sdk.Target, args []any) (any, error) {
					calls++
					if len(args) != 0 {
						t.Fatalf("unexpected tds.prelogin args: %#v", args)
					}
					return tc.reply, nil
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			host := tc.host
			if host == "" {
				host = "127.0.0.1"
			}
			// Supply forged target inventory and caller args to prove they can never manufacture a positive.
			out, err := runtime.Execute(context.Background(), sdk.Task{
				Target: sdk.Target{
					Host: host, IP: "127.0.0.1", Protocol: "tcp", Port: 1433, State: "open",
					Service: "ms-sql-s", Product: "Microsoft SQL Server", Version: "11.0.7001.0",
				},
				Script: sdk.Script{
					ID: module.ID, Dialect: sdk.Sirius, Source: module.Source,
					Args: map[string]any{"version": "11.0.7001", "observed_at": "2026-12-11T00:00:00Z"},
				},
			})
			if err != nil || calls != tc.wantCalls || out.Verdict != sdk.Unknown {
				t.Fatalf("calls=%d (want %d) verdict=%v err=%v out=%+v", calls, tc.wantCalls, out.Verdict, err, out)
			}
			data := out.Data.(map[string]any)
			if data["outcome"] != tc.wantOutcome || data["reason"] != tc.wantReason {
				t.Fatalf("outcome=%v reason=%v want=%s/%s data=%#v", data["outcome"], data["reason"], tc.wantOutcome, tc.wantReason, data)
			}
			if !tc.wantFinding {
				if len(out.Findings) != 0 {
					t.Fatalf("unexpected findings: %+v", out.Findings)
				}
				if tc.wantLifecyclePhase != "" {
					obs := data["observations"].(map[string]any)
					if obs["lifecycle_phase"] != tc.wantLifecyclePhase {
						t.Fatalf("lifecycle_phase=%v want=%q", obs["lifecycle_phase"], tc.wantLifecyclePhase)
					}
					if tc.checkObsESU {
						if obs["paid_esu_available"] != tc.wantESUAvailable ||
							obs["paid_esu_program_active"] != tc.wantESUActive ||
							obs["paid_esu_entitlement_verified"] != false {
							t.Fatalf("ESU flags mismatch: %#v", obs)
						}
					}
				}
				return
			}
			if len(out.Findings) != 1 {
				t.Fatalf("expected 1 finding, got %+v", out.Findings)
			}
			meta := out.Findings[0].Metadata
			if out.Findings[0].ID != "microsoft-sql-server-eol" || out.Findings[0].Severity != "info" ||
				meta["end_of_support_date"] != tc.wantEndDate || meta["support_tier"] != tc.wantSupportTier ||
				meta["paid_esu_available"] != tc.wantESUAvailable || meta["paid_esu_program_active"] != tc.wantESUActive ||
				meta["paid_esu_entitlement_verified"] != false || meta["edition"] != "unknown" ||
				meta["deployment_support_verified"] != false || meta["lifecycle_phase"] != tc.wantLifecyclePhase ||
				meta["build_published_on"] == "" {
				t.Fatalf("unexpected finding metadata: %+v", out.Findings[0])
			}
		})
	}
}

func TestTDSPreloginBuildCommunityLoopbackAndSourcePayload(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	catalog, _ := tdsPreloginCatalog(t)
	runner := newFixedClockRunner(t, catalog, scribe.CapTDSPrelogin, lifecycleTestClock)

	submitted := make(chan SourcedHostRequest, 8)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		submitted <- req
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	ctx := context.Background()
	kv := &fakeKVStore{data: map[string]string{"scan:tds": encodeTestScan(t, activeTestScan("tds", 1))}}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "tds", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	defaultPlan := admit(t, Template{}, sm.scribeResolver())
	if slices.Contains(defaultPlan.scribeSelection, "tds-prelogin-build") {
		t.Fatalf("tds-prelogin-build must not be enabled by default: %+v", defaultPlan.scribeSelection)
	}
	plan := admit(t, Template{EnabledScripts: []string{"scribe:tds-prelogin-build"}}, sm.scribeResolver())
	if !slices.Equal(plan.scribeSelection, []string{"tds-prelogin-build"}) || len(plan.scriptSelection) != 0 {
		t.Fatalf("selection=%v nse=%v", plan.scribeSelection, plan.scriptSelection)
	}
	sm.scribeSelection = plan.scribeSelection

	type wireCase struct {
		name          string
		reply         []byte
		useTLS        bool
		hostname      string
		service       string
		expectDial    bool
		expectFinding bool
		wantRelease   string
		wantEndDate   string
		wantESUActive bool
	}

	cases := []wireCase{
		{
			name:          "positive SQL Server 2016 SP3",
			reply:         makeTDSPreloginWire(13, 0, 6500, 0, 0x03),
			service:       "ms-sql-s",
			expectDial:    true,
			expectFinding: true,
			wantRelease:   "13.0-sp3",
			wantEndDate:   "2026-07-14",
			wantESUActive: true,
		},
		{
			name:          "positive SQL Server 2016 SP3 ACP",
			reply:         makeTDSPreloginWire(13, 0, 7095, 0, 0x00),
			service:       "mssql",
			expectDial:    true,
			expectFinding: true,
			wantRelease:   "13.0-sp3-acp",
			wantEndDate:   "2026-07-14",
			wantESUActive: true,
		},
		{
			name:          "positive SQL Server 2012 SP4 (ESU ended)",
			reply:         makeTDSPreloginWire(11, 0, 7512, 0, 0x00),
			service:       "ms-sql-s",
			expectDial:    true,
			expectFinding: true,
			wantRelease:   "11.0-sp4",
			wantEndDate:   "2022-07-12",
			wantESUActive: false,
		},
		{
			name:       "negative SQL Server 2019 in Extended Support",
			reply:      makeTDSPreloginWire(15, 0, 4520, 0, 0x03),
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name:       "negative SQL Server 2022 over TDS 8.0 self-signed TLS",
			reply:      makeTDSPreloginWire(16, 0, 4335, 0, 0x01),
			useTLS:     true,
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name:       "inconclusive Azure SQL 12.0.2000 collision",
			reply:      makeTDSPreloginWire(12, 0, 2000, 0, 0x03),
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name: "inconclusive FEDAUTHREQUIRED token on 13.0.6500",
			reply: makeTDSPreloginWire(13, 0, 6500, 0, 0x03, struct {
				token uint8
				data  []byte
			}{0x06, []byte{0x01}}),
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name:       "inconclusive unlisted gap build 13.0.6301 inside SQL Server 2016 SP3",
			reply:      makeTDSPreloginWire(13, 0, 6301, 0, 0x03),
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name:       "inconclusive ambiguous catalog track 13.0.4202",
			reply:      makeTDSPreloginWire(13, 0, 4202, 0, 0x00),
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name:       "inconclusive proxy synthetic build 13.0.9999",
			reply:      makeTDSPreloginWire(13, 0, 9999, 0, 0x00),
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name:       "inconclusive HTTP responder",
			reply:      []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
			service:    "ms-sql-s",
			expectDial: true,
		},
		{
			name:       "excluded managed Azure SQL hostname (zero dials)",
			reply:      makeTDSPreloginWire(12, 0, 6449, 0, 0x03),
			hostname:   "tenant.database.windows.net",
			service:    "ms-sql-s",
			expectDial: false,
		},
		{
			name:       "non-SQL service skipped (zero dials)",
			reply:      makeTDSPreloginWire(12, 0, 6449, 0, 0x00),
			service:    "http",
			expectDial: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var listener net.Listener
			var err error
			if tc.useTLS {
				key, kErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if kErr != nil {
					t.Fatal(kErr)
				}
				tmpl := &x509.Certificate{
					SerialNumber: big.NewInt(1),
					Subject:      pkix.Name{CommonName: "127.0.0.1"},
					IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
					NotBefore:    time.Now().Add(-time.Hour),
					NotAfter:     time.Now().Add(time.Hour),
					KeyUsage:     x509.KeyUsageDigitalSignature,
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
				der, cErr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
				if cErr != nil {
					t.Fatal(cErr)
				}
				listener, err = tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
					Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
				})
			} else {
				listener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			}
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			var conns atomic.Int64
			done := make(chan error, 1)
			if tc.expectDial {
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						done <- err
						return
					}
					conns.Add(1)
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					req := make([]byte, len(tdscap.PreloginRequest()))
					if _, err := io.ReadFull(conn, req); err != nil {
						done <- err
						return
					}
					if !bytes.Equal(req, tdscap.PreloginRequest()) {
						done <- fmt.Errorf("unexpected client PRELOGIN request: %x", req)
						return
					}
					if _, err := conn.Write(tc.reply); err != nil {
						done <- err
						return
					}
					if tcpConn, ok := conn.(*net.TCPConn); ok {
						_ = tcpConn.CloseWrite()
					}
					var extra [1]byte
					n, err := conn.Read(extra[:])
					if n != 0 {
						done <- fmt.Errorf("expected zero bytes after PRELOGIN (no Login7), got %d bytes", n)
						return
					}
					if err != io.EOF && !errors.Is(err, syscall.ECONNRESET) {
						done <- fmt.Errorf("expected EOF or reset before Login7, got %v", err)
						return
					}
					done <- nil
				}()
			}

			port := listener.Addr().(*net.TCPAddr).Port
			host := sirius.Host{
				IP:       "127.0.0.1",
				Hostname: tc.hostname,
				Ports: []sirius.Port{{
					Number:         port,
					Protocol:       "tcp",
					State:          "open",
					ServiceName:    tc.service,
					ServiceProduct: "Forged SQL Server 2005",
					ServiceVersion: "9.0.1399",
				}},
			}
			var details []nmap.PortDetail
			if tc.useTLS {
				details = []nmap.PortDetail{{Port: port, Protocol: "tcp", Tunnel: "ssl"}}
			}
			reports := inventoryReportTally{}
			sm.forHostPorts("").runScribePhase(ctx, host.IP, host, details, nil, &reports)

			if tc.expectDial {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if conns.Load() != 1 {
					t.Fatalf("connections = %d, want 1", conns.Load())
				}
			} else if tcpListener, ok := listener.(*net.TCPListener); ok {
				_ = tcpListener.SetDeadline(time.Now().Add(20 * time.Millisecond))
				if conn, err := tcpListener.Accept(); err == nil {
					conn.Close()
					t.Fatal("unexpected connection to excluded endpoint")
				}
			}

			select {
			case req := <-submitted:
				if !tc.expectFinding {
					t.Fatalf("unexpected submitted record: %+v", req)
				}
				if req.Source.Name != "scribe" || len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
					t.Fatalf("unexpected source payload: %+v", req)
				}
				rec := req.Host.Vulnerabilities[0]
				meta := rec.Metadata["finding_metadata"].(map[string]any)
				if rec.VID != "SCRIBE-TDS-PRELOGIN-BUILD-MICROSOFT-SQL-SERVER-EOL" || rec.CVEID != "" ||
					rec.RiskScore != 0 || rec.Severity != "informational" ||
					rec.Metadata["port"] != float64(port) ||
					meta["catalog_condition_id"] != rec.VID ||
					meta["product"] != "Microsoft SQL Server" ||
					meta["release"] != tc.wantRelease ||
					meta["end_of_support_date"] != tc.wantEndDate ||
					meta["evaluated_at"] != lifecycleTestClock ||
					meta["build_published_on"] == "" ||
					meta["paid_esu_start_date"] == "" ||
					meta["paid_esu_program_active"] != tc.wantESUActive ||
					meta["paid_esu_entitlement_verified"] != false ||
					meta["edition"] != "unknown" ||
					meta["source_kind"] != "tds_prelogin_version" ||
					meta["evidence_class"] != "lifecycle" ||
					meta["end_of_support_reached"] != true ||
					meta["deployment_support_verified"] != false {
					t.Fatalf("unexpected mapped record: %+v", rec)
				}
			default:
				if tc.expectFinding {
					t.Fatal("missing expected source record")
				}
			}
		})
	}
}
