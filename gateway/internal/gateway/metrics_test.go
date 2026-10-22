package gateway

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestDatapathMetricsCollector(t *testing.T) {
	sender := &fakeSender{}
	d, _ := newTestDatapath(t, sender)
	d.stats.rxFromLAN.Add(3)
	d.stats.dropACL.Add(2)

	reg := prometheus.NewRegistry()
	reg.MustRegister(newDatapathCollector(d))

	srv := httptest.NewServer(promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		`tgateway_datapath_packets_total{dir="rx_lan"} 3`,
		`tgateway_datapath_drops_total{reason="acl_denied"} 2`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
}
