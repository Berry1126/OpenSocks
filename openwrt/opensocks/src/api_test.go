package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthenticatedRequestRetriesTransient20001(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) < 2 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"fail","code":20001,"error":"auth service failed"}`))
			return
		}
		_, _ = w.Write([]byte(`{"lines":[]}`))
	}))
	defer server.Close()

	client := newAPIClient(server.URL)
	var delays []time.Duration
	client.sleep = func(delay time.Duration) { delays = append(delays, delay) }

	if _, err := client.getLines(); err != nil {
		t.Fatalf("getLines returned error after retry: %v", err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2", got)
	}
	if len(delays) != 1 || delays[0] != time.Second {
		t.Fatalf("retry delays = %v, want [1s]", delays)
	}
}

func TestAuthenticatedRequestDoesNotRetryOtherErrors(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"state":{"Success":false,"Code":20002,"Error":"bad parameter"}}`))
	}))
	defer server.Close()

	client := newAPIClient(server.URL)
	client.sleep = func(time.Duration) { t.Fatal("unexpected retry") }

	_, err := client.getLines()
	if !isAPIErrorCode(err, 20002) {
		t.Fatalf("getLines error = %v, want API code 20002", err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("request count = %d, want 1", got)
	}
}

func TestAuthenticatedRequestStopsAfterTwoAttempts(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"status":"fail","code":20001,"error":"auth service failed"}`))
	}))
	defer server.Close()

	client := newAPIClient(server.URL)
	client.sleep = func(time.Duration) {}

	_, err := client.getLines()
	if !isAPIErrorCode(err, 20001) {
		t.Fatalf("getLines error = %v, want API code 20001", err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("request count = %d, want 2", got)
	}
}

func TestDoParsesSessionCookieFromMultipleSetCookieHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "OTHER=1; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/")
		w.Header().Add("Set-Cookie", sessionCookie+"=abc123token; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/; HttpOnly")
		_, _ = w.Write([]byte(`{"lines":[]}`))
	}))
	defer server.Close()

	client := newAPIClient(server.URL)
	if _, err := client.getLines(); err != nil {
		t.Fatalf("getLines returned error: %v", err)
	}
	_, gotCookie := client.authValues()
	if gotCookie != "abc123token" {
		t.Fatalf("cookie = %q, want abc123token", gotCookie)
	}
}
