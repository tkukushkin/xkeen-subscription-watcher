package main

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

func typeFilterSubscription() string {
	return strings.Join([]string{
		makeVlessURL("u1", "vl-reality.example.com", 443, "VL Reality", map[string]string{
			"type": "tcp", "security": "reality", "sni": "s.example.com", "pbk": "pub", "flow": "xtls-rprx-vision",
		}),
		makeVlessURL("u2", "vl-plain.example.com", 443, "VL Plain", map[string]string{
			"type": "tcp",
		}),
		makeVmessURL(map[string]any{
			"add": "vm-plain.example.com", "port": 443, "id": "id1", "net": "tcp",
		}, "VM Plain"),
		makeVmessURL(map[string]any{
			"add": "vm-tls.example.com", "port": 443, "id": "id2", "net": "tcp", "tls": "tls", "sni": "s.example.com",
		}, "VM TLS"),
		makeTrojanURL("pw", "tr-tls.example.com", 443, "TR TLS", map[string]string{
			"type": "ws", "security": "tls", "sni": "s.example.com", "host": "s.example.com", "path": "/p",
		}),
	}, "\n")
}

func runTypeFilter(t *testing.T, args ...string) map[string]any {
	t.Helper()
	sub := newHeaderRecorder(t, typeFilterSubscription())
	dir := t.TempDir()
	all := append([]string{"--output-dir", dir, "--no-restart", "--no-hwid"}, args...)
	all = append(all, fmt.Sprintf("s=%s/s", sub.URL))
	if err := run(all); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	return loadConfig(t, dir, "s")
}

func sortedTags(cfg map[string]any) []string {
	tags := configTags(cfg)
	sort.Strings(tags)
	return tags
}

func TestProxyType(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		protocol string
		security string
	}{
		{
			"vless reality",
			makeVlessURL("u", "h.example.com", 443, "", map[string]string{
				"type": "tcp", "security": "reality", "sni": "s", "pbk": "p",
			}),
			"vless", "reality",
		},
		{
			"vless empty security is none",
			makeVlessURL("u", "h.example.com", 443, "", map[string]string{"type": "tcp"}),
			"vless", "none",
		},
		{
			"vmess plain",
			makeVmessURL(map[string]any{"add": "h.example.com", "port": 443, "id": "i", "net": "tcp"}, ""),
			"vmess", "none",
		},
		{
			"vmess tls",
			makeVmessURL(map[string]any{"add": "h.example.com", "port": 443, "id": "i", "net": "tcp", "tls": "tls", "sni": "s"}, ""),
			"vmess", "tls",
		},
		{
			"trojan tls",
			makeTrojanURL("pw", "h.example.com", 443, "", map[string]string{"security": "tls"}),
			"trojan", "tls",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parseProxyURL(tc.raw)
			if err != nil {
				t.Fatalf("parseProxyURL(%q): %v", tc.raw, err)
			}
			protocol, security := proxyType(p)
			if protocol != tc.protocol || security != tc.security {
				t.Errorf("proxyType() = (%q, %q), want (%q, %q)", protocol, security, tc.protocol, tc.security)
			}
		})
	}
}

func TestTypeFilterAllows(t *testing.T) {
	f, err := newTypeFilter([]string{"vless"}, []string{"vmess"}, nil, []string{"none"})
	if err != nil {
		t.Fatalf("newTypeFilter: %v", err)
	}
	cases := []struct {
		protocol string
		security string
		want     bool
	}{
		{"vless", "reality", true},
		{"vless", "tls", true},
		{"vless", "none", false},
		{"vmess", "tls", false},
		{"trojan", "tls", false},
	}
	for _, tc := range cases {
		if got := f.allows(tc.protocol, tc.security); got != tc.want {
			t.Errorf("allows(%q, %q) = %v, want %v", tc.protocol, tc.security, got, tc.want)
		}
	}
}

func TestTypeFilterValidation(t *testing.T) {
	if _, err := newTypeFilter([]string{"bogus"}, nil, nil, nil); err == nil {
		t.Error("expected error for unknown protocol")
	}
	if _, err := newTypeFilter(nil, nil, []string{"bogus"}, nil); err == nil {
		t.Error("expected error for unknown security")
	}
	if _, err := newTypeFilter(nil, []string{"VMESS"}, nil, nil); err != nil {
		t.Errorf("protocol should be case-insensitive: %v", err)
	}
	for _, tc := range []struct {
		name string
		list []string
	}{
		{"empty protocol", []string{""}},
		{"comma-separated protocol", []string{"vless,trojan"}},
	} {
		if _, err := newTypeFilter(tc.list, nil, nil, nil); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
	if _, err := newTypeFilter(nil, nil, nil, []string{""}); err == nil {
		t.Error("empty value in --exclude-security must not silently disable the filter")
	}
}

func TestExcludeProtocol(t *testing.T) {
	cfg := runTypeFilter(t, "--exclude-protocol", "vmess")
	assertDeepEqual(t, sortedTags(cfg), []string{"s--TR TLS", "s--VL Plain", "s--VL Reality"})
}

func TestIncludeProtocol(t *testing.T) {
	cfg := runTypeFilter(t, "--include-protocol", "vless", "--include-protocol", "trojan")
	assertDeepEqual(t, sortedTags(cfg), []string{"s--TR TLS", "s--VL Plain", "s--VL Reality"})
}

func TestExcludeSecurityNone(t *testing.T) {
	cfg := runTypeFilter(t, "--exclude-security", "none")
	assertDeepEqual(t, sortedTags(cfg), []string{"s--TR TLS", "s--VL Reality", "s--VM TLS"})
}

func TestIncludeSecurityReality(t *testing.T) {
	cfg := runTypeFilter(t, "--include-security", "reality")
	assertDeepEqual(t, sortedTags(cfg), []string{"s--VL Reality"})
}

func TestInvalidProtocolFailsBeforeFetching(t *testing.T) {
	sub := newHeaderRecorder(t, typeFilterSubscription())
	err := run([]string{"--output-dir", t.TempDir(), "--no-restart", "--no-hwid", "--exclude-protocol", "bogus", fmt.Sprintf("s=%s/s", sub.URL)})
	if err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("expected error mentioning the protocol, got %v", err)
	}
	if sub.count() != 0 {
		t.Error("subscription must not be fetched with an invalid protocol")
	}
}
