package include_test

import (
	"testing"

	"mio/adapter"
	"mio/include"
	"mio/option"
)

func TestDownloadFrameSizes(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   option.Inbound
		want int
	}{
		{"anytls", option.Inbound{Protocol: "anytls", TLS: &option.TLS{}}, 65535},
		{"vmess", option.Inbound{Protocol: "vmess"}, 15000},
		{"snell5", option.Inbound{Protocol: "snell", Version: 5, UserID: 7}, 16383},
		{"snell5-multi", option.Inbound{Protocol: "snell", Version: 5, Authentication: "psk"}, 16383},
		{"snell6", option.Inbound{Protocol: "snell", Version: 6, UserID: 7}, 0},
		{"snell6-unshaped", option.Inbound{Protocol: "snell", Version: 6, Mode: "unshaped", UserID: 7}, 65535},
		{"snell6-multi", option.Inbound{Protocol: "snell", Version: 6, Mode: "unshaped", Authentication: "psk"}, 65535},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory, err := include.Lookup(tc.in.Protocol)
			if err != nil {
				t.Fatal(err)
			}
			cred := adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: "b287d55e-43d7-4017-9a63-8c9a919089c0"}}}
			if tc.in.UserID == 0 {
				cred.Users[8] = adapter.Credential{Key: "eb4648b9-5ee2-4937-b680-9f7c12dde933"}
			}
			server, err := factory.New(tc.in, cred, adapter.Handle{})
			if err != nil {
				t.Fatal(err)
			}
			if server.Retire != nil {
				defer server.Retire()
			}
			if server.TCPFrameSize != tc.want {
				t.Fatalf("download frame size = %d, want %d", server.TCPFrameSize, tc.want)
			}
		})
	}
}
