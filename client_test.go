package impulsecompute

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClientAuthIdempotencyAndRetries(t *testing.T) {
	var attempts atomic.Int32
	var seenIdem string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer icompk_v1_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			idem := r.Header.Get("Idempotency-Key")
			if idem == "" {
				t.Fatalf("missing Idempotency-Key on POST")
			}
			if seenIdem == "" {
				seenIdem = idem
			} else if seenIdem != idem {
				t.Fatalf("Idempotency-Key changed across retry: %s vs %s", seenIdem, idem)
			}
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":503,"code":"service_unavailable","detail":"try again","retryable":true}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sbx_01test", "state": "running"})
			return
		}
		if r.Header.Get("Idempotency-Key") != "" {
			t.Fatalf("GET must not carry Idempotency-Key")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "env_01test", "plan": "compute-pro"})
	}))
	defer srv.Close()

	c := New(Config{APIKey: "icompk_v1_test", BaseURL: srv.URL, HTTPClient: srv.Client()})
	env, err := c.GetEnvironment(context.Background())
	if err != nil || env["id"] != "env_01test" {
		t.Fatalf("GetEnvironment: %v %+v", err, env)
	}
	sbx, err := c.CreateSandbox(context.Background(), map[string]any{"template": "desktop-browser"})
	if err != nil || sbx["id"] != "sbx_01test" || attempts.Load() != 2 {
		t.Fatalf("CreateSandbox retry: err=%v sbx=%+v attempts=%d", err, sbx, attempts.Load())
	}
}

func TestRFC9457ErrorAndPathGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"status":404,"code":"resource_not_found","title":"Not found","detail":"no such service","request_id":"req_123"}`))
	}))
	defer srv.Close()

	c := New(Config{APIKey: "icompk_v1_test", BaseURL: srv.URL, HTTPClient: srv.Client()})
	_, err := c.GetService(context.Background(), "missing")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 404 || ae.Code != "resource_not_found" || ae.RequestID != "req_123" {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := c.GetService(context.Background(), "../etc/passwd"); err == nil {
		t.Fatal("expected path traversal segment to be rejected")
	}
}

func TestWebhookSignatureVerification(t *testing.T) {
	secret := "whsec_compute_test"
	body := []byte(`{"event":"alert.opened","kind":"ci_runner"}`)
	sig := SignWebhookPayload(secret, body)
	if !VerifyWebhookSignature(body, sig, secret) {
		t.Fatal("expected valid signature to pass")
	}
	if VerifyWebhookSignature(body, sig+"00", secret) {
		t.Fatal("expected invalid signature to fail")
	}
	if VerifyWebhookSignature(body, sig, "wrong") {
		t.Fatal("expected wrong secret to fail")
	}
}
