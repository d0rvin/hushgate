package main

import (
	"testing"
	"time"
)

func TestValidateServerFlags(t *testing.T) {
	validDefaults := serverFlagValues{
		keepAlive:        5 * time.Second,
		dialTimeout:      15 * time.Second,
		handshakeTimeout: 10 * time.Second,
		maxHandshakes:    64,
		udpIdleTimeout:   30 * time.Second,
		udpMaxSessions:   256,
		clockSkew:        5 * time.Minute,
		shutdownTimeout:  5 * time.Second,
	}
	if err := validateServerFlags(validDefaults); err != nil {
		t.Fatalf("expected default flags to pass, got %v", err)
	}

	minBounds := serverFlagValues{
		keepAlive:        time.Second,
		dialTimeout:      time.Second,
		handshakeTimeout: 3 * time.Second,
		maxHandshakes:    1,
		udpIdleTimeout:   5 * time.Second,
		udpMaxSessions:   16,
		clockSkew:        30 * time.Second,
		shutdownTimeout:  time.Second,
	}
	if err := validateServerFlags(minBounds); err != nil {
		t.Fatalf("expected min bounds to pass, got %v", err)
	}

	maxBounds := serverFlagValues{
		keepAlive:        60 * time.Second,
		dialTimeout:      120 * time.Second,
		handshakeTimeout: 60 * time.Second,
		maxHandshakes:    4096,
		udpIdleTimeout:   600 * time.Second,
		udpMaxSessions:   65535,
		clockSkew:        30 * time.Minute,
		shutdownTimeout:  60 * time.Second,
	}
	if err := validateServerFlags(maxBounds); err != nil {
		t.Fatalf("expected max bounds to pass, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*serverFlagValues)
	}{
		{"keepalive too small", func(v *serverFlagValues) { v.keepAlive = 500 * time.Millisecond }},
		{"keepalive too large", func(v *serverFlagValues) { v.keepAlive = 61 * time.Second }},
		{"dial-timeout too small", func(v *serverFlagValues) { v.dialTimeout = 0 }},
		{"dial-timeout too large", func(v *serverFlagValues) { v.dialTimeout = 121 * time.Second }},
		{"handshake-timeout too small", func(v *serverFlagValues) { v.handshakeTimeout = 2 * time.Second }},
		{"handshake-timeout too large", func(v *serverFlagValues) { v.handshakeTimeout = 61 * time.Second }},
		{"max-handshakes zero", func(v *serverFlagValues) { v.maxHandshakes = 0 }},
		{"max-handshakes too large", func(v *serverFlagValues) { v.maxHandshakes = 4097 }},
		{"udp-idle-timeout too small", func(v *serverFlagValues) { v.udpIdleTimeout = 4 * time.Second }},
		{"udp-idle-timeout too large", func(v *serverFlagValues) { v.udpIdleTimeout = 601 * time.Second }},
		{"udp-max-sessions too small", func(v *serverFlagValues) { v.udpMaxSessions = 15 }},
		{"udp-max-sessions too large", func(v *serverFlagValues) { v.udpMaxSessions = 65536 }},
		{"clock-skew too small", func(v *serverFlagValues) { v.clockSkew = 10 * time.Second }},
		{"clock-skew too large", func(v *serverFlagValues) { v.clockSkew = 31 * time.Minute }},
		{"shutdown-timeout zero", func(v *serverFlagValues) { v.shutdownTimeout = 0 }},
		{"shutdown-timeout too large", func(v *serverFlagValues) { v.shutdownTimeout = 61 * time.Second }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := validDefaults
			tc.mutate(&v)
			if err := validateServerFlags(v); err == nil {
				t.Fatalf("expected %s to fail validation", tc.name)
			}
		})
	}
}
