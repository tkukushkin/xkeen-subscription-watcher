package main

import "testing"

func TestSecurityIsCaseInsensitive(t *testing.T) {
	tests := []struct {
		name         string
		url          string
		wantSecurity string
		wantSettings string
	}{
		{
			name: "vless REALITY",
			url: makeVlessURL("user", "vl.example.com", 443, "VL", map[string]string{
				"type":     "tcp",
				"security": "REALITY",
				"sni":      "vl.example.com",
				"pbk":      "pub-key",
			}),
			wantSecurity: "reality",
			wantSettings: "realitySettings",
		},
		{
			name: "trojan TLS",
			url: makeTrojanURL("pass", "tj.example.com", 443, "TJ", map[string]string{
				"type":     "tcp",
				"security": "TLS",
			}),
			wantSecurity: "tls",
			wantSettings: "tlsSettings",
		},
		{
			name: "vmess TLS",
			url: makeVmessURL(map[string]any{
				"add":  "vm.example.com",
				"port": 443,
				"id":   "vm-uuid",
				"net":  "tcp",
				"tls":  "TLS",
			}, "VM"),
			wantSecurity: "tls",
			wantSettings: "tlsSettings",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newTestServer(map[string]testResponse{
				"/sub": {body: tt.url},
			})
			defer srv.Close()

			tmpDir := t.TempDir()
			err := runMain(t,
				"--output-dir", tmpDir,
				"--no-restart",
				"--tag", "s",
				"--url", srv.URL+"/sub",
			)
			if err != nil {
				t.Fatalf("run failed: %v", err)
			}

			got := loadConfig(t, tmpDir, "s")
			outbounds := got["outbounds"].([]any)
			if len(outbounds) != 1 {
				t.Fatalf("expected 1 outbound, got %d", len(outbounds))
			}
			ss := outbounds[0].(map[string]any)["streamSettings"].(map[string]any)
			if ss["security"] != tt.wantSecurity {
				t.Errorf("expected security %q, got %q", tt.wantSecurity, ss["security"])
			}
			if _, ok := ss[tt.wantSettings]; !ok {
				t.Errorf("expected %s in streamSettings, got %v", tt.wantSettings, ss)
			}
		})
	}
}
