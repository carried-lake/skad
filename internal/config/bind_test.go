package config

import "testing"

func TestBindEsLoopback(t *testing.T) {
	casos := []struct {
		bind string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.10.20.30", true},
		{"::1", true},
		{"[::1]", true},
		{"localhost", true},
		{"LOCALHOST", true},
		{" localhost ", true},
		{"", false},
		{"0.0.0.0", false},
		{"::", false},
		{"192.168.1.10", false},
		{"10.0.0.5", false},
		{"panel.example.com", false},
		{"  ", false},
	}
	for _, caso := range casos {
		if got := BindEsLoopback(caso.bind); got != caso.want {
			t.Errorf("BindEsLoopback(%q) = %v, quiero %v", caso.bind, got, caso.want)
		}
	}
}
