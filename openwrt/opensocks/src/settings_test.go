package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMultilineUCISettings(t *testing.T) {
	got := parseUCISettings("opensocks.settings=settings\n" +
		"opensocks.settings.include_domains='one.example\ntwo.example'\n" +
		"opensocks.settings.exclude_cidrs='192.0.2.0/24\n198.51.100.0/24'\n" +
		"opensocks.settings.region='Xi'\\''an=1'\n" +
		"opensocks.settings.exclude_regions='one' 'two'\n" +
		"opensocks.settings.mode='smart'")
	want := map[string]string{
		"include_domains": "one.example\ntwo.example",
		"exclude_cidrs":   "192.0.2.0/24\n198.51.100.0/24",
		"region":          "Xi'an=1",
		"exclude_regions": "one two",
		"mode":            "smart",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("UCI settings = %#v, want %#v", got, want)
	}
}

func TestControlAndMobilePorts(t *testing.T) {
	for _, tc := range []struct {
		control, mobile         string
		wantControl, wantMobile int
		enabled                 bool
	}{
		{"65536", "", 9091, 9092, true},
		{"9092", "", 9092, 9092, false},
		{"9092", "9092", 9092, 9092, false},
		{"9092", "9093", 9092, 9093, true},
	} {
		s := settings{ControlPort: 9091, MobilePort: 9092, MobileEnabled: true}
		s.configurePorts(map[string]string{"control_port": tc.control, "mobile_port": tc.mobile})
		if s.ControlPort != tc.wantControl || s.MobilePort != tc.wantMobile || s.MobileEnabled != tc.enabled {
			t.Errorf("ports for %q, %q = %d, %d, enabled=%t", tc.control, tc.mobile, s.ControlPort, s.MobilePort, s.MobileEnabled)
		}
	}
}

func TestFailedSettingsWriteKeepsConnection(t *testing.T) {
	// No uci in PATH. A write failure should reach the caller before any restart.
	t.Setenv("PATH", t.TempDir())
	ctl := newController(&settings{})
	done := make(chan struct{})
	ctl.engine.procs = []*managedProc{{done: done}}
	timer := time.AfterFunc(5*time.Second, func() { close(done) })
	defer timer.Stop()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("{\"mode\":\"global\"}"))
	newServer(ctl).handleSettings(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "set UCI option mode") || !ctl.engine.isRunning() {
		t.Fatalf("failed update response = %d %s", rec.Code, rec.Body.String())
	}
}

func TestUCIStagingAndCommit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell stub for the OpenWrt CLI")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", filepath.Join(dir, "trace"))
	stub := "#!/bin/sh\n" +
		"[ \"$1\" = -q ] && [ \"$2\" = -t ] && [ -d \"$3\" ] || exit 2\n" +
		"printf '%s %s\\n' \"$4\" \"$3\" >> \"$TRACE\"\n" +
		"[ \"$4\" != \"$FAIL\" ]\n"
	if err := os.WriteFile(filepath.Join(dir, "uci"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []string{"set", "commit", ""} {
		t.Setenv("FAIL", fail)
		if err := os.WriteFile(os.Getenv("TRACE"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		err := saveSettings(map[string]string{"mode": "smart", "region": "test"})
		if (fail == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), fail+" UCI")) {
			t.Fatalf("failure at %q: %v", fail, err)
		}
		b, err := os.ReadFile(os.Getenv("TRACE"))
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Fields(string(b))
		if len(args) < 2 || args[0] != "set" {
			t.Fatalf("unexpected trace: %s", b)
		}
		stage := args[1]
		want := []string{"set", stage}
		if fail != "set" {
			want = append(want, "set", stage, "commit", stage)
		}
		if !reflect.DeepEqual(args, want) {
			t.Fatalf("unexpected trace: %s", b)
		}
		if _, err := os.Stat(stage); !os.IsNotExist(err) {
			t.Fatalf("staging directory not removed: %s", stage)
		}
	}
}

func TestQueuedRecoveryHonorsManualDisconnect(t *testing.T) {
	ctl := newController(&settings{})
	ctl.setManualDisconnect(true)
	if err := ctl.recoverConnection(); err != nil || !ctl.isManualDisconnect() {
		t.Fatalf("recovery attempted a connection after disconnect: %v", err)
	}
}
