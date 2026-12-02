package zeroconf

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	testService  = "_p2p._udp"
	testInstance = "peer1"
	testSvcName  = "_p2p._udp.local."
	testInstName = "peer1._p2p._udp.local."
	testHostName = "host1.local."
)

func hdr(name string, rrtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: 120}
}

func ptrRR() dns.RR {
	return &dns.PTR{Hdr: hdr(testSvcName, dns.TypePTR), Ptr: testInstName}
}

func txtRR(txt ...string) dns.RR {
	return &dns.TXT{Hdr: hdr(testInstName, dns.TypeTXT), Txt: txt}
}

// roundTrip packs and unpacks msg, so the test exercises what the client
// actually sees on the wire.
func roundTrip(t *testing.T, msg *dns.Msg) *dns.Msg {
	t.Helper()
	buf, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	out := new(dns.Msg)
	if err := out.Unpack(buf); err != nil {
		t.Fatal(err)
	}
	return out
}

// process runs msg through the same parsing and filtering as the client
// mainloop and returns the entries that would be emitted.
func process(t *testing.T, msg *dns.Msg, opts ...ClientOption) []*ServiceEntry {
	t.Helper()
	conf := applyOpts(opts...)
	params := defaultParams(testService)
	params.acceptTXTOnly = conf.acceptTXTOnly
	params.isBrowsing = true

	now := time.Now()
	var emitted []*ServiceEntry
	for _, e := range parseEntries(roundTrip(t, msg), params, now) {
		if e.Expiry.After(now) && params.isComplete(e) {
			emitted = append(emitted, e)
		}
	}
	return emitted
}

// jsPacket is shaped like a js-libp2p mDNS response: a PTR record and one TXT
// record per multiaddr, all in the answer section, with no SRV, A or AAAA.
func jsPacket() *dns.Msg {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		ptrRR(),
		txtRR("dnsaddr=/ip4/192.168.1.2/tcp/4001/p2p/QmPeer"),
		txtRR("dnsaddr=/ip4/192.168.1.2/udp/4001/quic-v1/p2p/QmPeer"),
	}
	return msg
}

var jsTXT = []string{
	"dnsaddr=/ip4/192.168.1.2/tcp/4001/p2p/QmPeer",
	"dnsaddr=/ip4/192.168.1.2/udp/4001/quic-v1/p2p/QmPeer",
}

func TestTXTOnlyEntryDroppedByDefault(t *testing.T) {
	if got := process(t, jsPacket()); len(got) != 0 {
		t.Fatalf("expected TXT-only entry to be dropped by default, got %d entries", len(got))
	}
}

func TestTXTOnlyEntryAccepted(t *testing.T) {
	got := process(t, jsPacket(), AcceptTXTOnly())
	if len(got) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(got))
	}
	e := got[0]
	if e.Instance != testInstance {
		t.Errorf("instance: got %q, want %q", e.Instance, testInstance)
	}
	if !reflect.DeepEqual(e.Text, jsTXT) {
		t.Errorf("text: got %q, want %q", e.Text, jsTXT)
	}
}

func TestTXTOnlyEntryWithoutTXTDropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{ptrRR()}
	if got := process(t, msg, AcceptTXTOnly()); len(got) != 0 {
		t.Fatalf("expected PTR-only entry to be dropped, got %d entries", len(got))
	}
}

func TestTXTInExtraSection(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{ptrRR()}
	msg.Extra = []dns.RR{
		txtRR(jsTXT[0]),
		txtRR(jsTXT[1]),
	}
	got := process(t, msg, AcceptTXTOnly())
	if len(got) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(got))
	}
	if !reflect.DeepEqual(got[0].Text, jsTXT) {
		t.Errorf("text: got %q, want %q", got[0].Text, jsTXT)
	}
}

func TestTXTRecordsMergedWithoutDuplicates(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{ptrRR(), txtRR(jsTXT[0], jsTXT[1])}
	// The same records repeated in the additional section must not duplicate.
	msg.Extra = []dns.RR{txtRR(jsTXT[1]), txtRR(jsTXT[0])}
	got := process(t, msg, AcceptTXTOnly())
	if len(got) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(got))
	}
	if !reflect.DeepEqual(got[0].Text, jsTXT) {
		t.Errorf("text: got %q, want %q", got[0].Text, jsTXT)
	}
}

// goPacket is shaped like a response from this package's server: PTR in the
// answer section, SRV, TXT, A and AAAA in the additional section.
func goPacket() *dns.Msg {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{ptrRR()}
	msg.Extra = []dns.RR{
		&dns.SRV{Hdr: hdr(testInstName, dns.TypeSRV), Port: 4001, Target: testHostName},
		txtRR(jsTXT...),
		&dns.A{Hdr: hdr(testHostName, dns.TypeA), A: net.ParseIP("192.168.1.2").To4()},
		&dns.AAAA{Hdr: hdr(testHostName, dns.TypeAAAA), AAAA: net.ParseIP("fe80::1")},
	}
	return msg
}

func TestFullServiceEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []ClientOption
	}{
		{"default", nil},
		{"AcceptTXTOnly", []ClientOption{AcceptTXTOnly()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := process(t, goPacket(), tc.opts...)
			if len(got) != 1 {
				t.Fatalf("expected 1 entry, got %d", len(got))
			}
			e := got[0]
			if e.Instance != testInstance {
				t.Errorf("instance: got %q, want %q", e.Instance, testInstance)
			}
			if e.HostName != testHostName || e.Port != 4001 {
				t.Errorf("host: got %s:%d, want %s:4001", e.HostName, e.Port, testHostName)
			}
			if !reflect.DeepEqual(e.Text, jsTXT) {
				t.Errorf("text: got %q, want %q", e.Text, jsTXT)
			}
			if len(e.AddrIPv4) != 1 || !e.AddrIPv4[0].Equal(net.ParseIP("192.168.1.2")) {
				t.Errorf("ipv4: got %v", e.AddrIPv4)
			}
			if len(e.AddrIPv6) != 1 || !e.AddrIPv6[0].Equal(net.ParseIP("fe80::1")) {
				t.Errorf("ipv6: got %v", e.AddrIPv6)
			}
		})
	}
}
