package nmap

import "testing"

func TestPortDetailTLSMailServices(t *testing.T) {
	for _, tc := range []struct {
		detail  PortDetail
		service string
		want    bool
	}{
		{PortDetail{Tunnel: "ssl"}, "smtp", true},
		{PortDetail{}, "smtps", true},
		{PortDetail{}, "submissions", true},
		{PortDetail{}, "imaps", true},
		{PortDetail{}, "pop3s", true},
		{PortDetail{}, "ssl/imap", true},
		{PortDetail{}, "smtp", false},
		{PortDetail{}, "submission", false},
		{PortDetail{}, "imap", false},
		{PortDetail{}, "pop3", false},
	} {
		if got := tc.detail.TLS(tc.service); got != tc.want {
			t.Errorf("PortDetail%+v.TLS(%q) = %v, want %v", tc.detail, tc.service, got, tc.want)
		}
	}
}
