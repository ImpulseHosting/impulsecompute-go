// Package impulsecompute provides a zero-dependency Go SDK for the ImpulseCompute
// Firecracker microVM API (workers, staging slots & canary rollouts, AI sandboxes,
// checkpoints & forks, Computer-Use desktop-browser VMs, NVMe volumes, Cloaked Secrets,
// egress firewall policies, Multi-Agent Service Grants, and GitHub Actions CI runners).
package impulsecompute

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAPIBaseURL = "https://api.impulsecompute.io/v1"
	Version           = "0.3.0"
)

var safeSegRE = regexp.MustCompile(`^[a-zA-Z0-9._:@-]{1,254}$`)

// APIError represents an RFC 9457 Problem Details or non-2xx HTTP response from ImpulseCompute.
type APIError struct {
	Status    int    `json:"status"`
	Code      string `json:"code"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	RequestID string `json:"request_id"`
	Retryable bool   `json:"retryable"`
}

func (e *APIError) Error() string {
	msg := e.Detail
	if msg == "" {
		msg = e.Title
	}
	if e.Code != "" {
		return fmt.Sprintf("impulsecompute: HTTP %d (%s): %s", e.Status, e.Code, msg)
	}
	return fmt.Sprintf("impulsecompute: HTTP %d: %s", e.Status, msg)
}

// SignWebhookPayload computes an HMAC-SHA256 webhook signature (`sha256=<hex>`).
func SignWebhookPayload(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature verifies an incoming `X-Impulse-Signature` or `X-Hub-Signature-256`
// header in constant time.
func VerifyWebhookSignature(payload []byte, signatureHeader, secret string) bool {
	if secret == "" || strings.TrimSpace(signatureHeader) == "" {
		return false
	}
	expected := SignWebhookPayload(secret, payload)
	return hmac.Equal([]byte(expected), []byte(strings.TrimSpace(signatureHeader)))
}

// Config configures a Client instance.
type Config struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
	MaxRetries int
}

// Client is a concurrency-safe ImpulseCompute REST API v1 client.
type Client struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	maxRetries int
}

// New constructs a Client, falling back to IMPULSE_COMPUTE_KEY / COMPUTE_API_KEY
// and IMPULSE_COMPUTE_API_URL when unset in cfg.
func New(cfg Config) *Client {
	key := strings.TrimSpace(cfg.APIKey)
	if key == "" {
		key = strings.TrimSpace(os.Getenv("IMPULSE_COMPUTE_KEY"))
	}
	if key == "" {
		key = strings.TrimSpace(os.Getenv("COMPUTE_API_KEY"))
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(os.Getenv("IMPULSE_COMPUTE_API_URL")), "/")
	}
	if base == "" {
		base = DefaultAPIBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	retries := cfg.MaxRetries
	if retries <= 0 {
		retries = 2
	}
	return &Client{
		apiKey:     key,
		baseURL:    base,
		httpClient: hc,
		maxRetries: retries,
	}
}

func safeSeg(val, label string) (string, error) {
	clean := strings.TrimSpace(val)
	if !safeSegRE.MatchString(clean) || strings.Contains(clean, "..") {
		return "", fmt.Errorf("impulsecompute: invalid %s", label)
	}
	return url.PathEscape(clean), nil
}

func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "go-sdk-" + hex.EncodeToString(b[:])
}

// Request executes an authenticated API call with automatic Idempotency-Key on mutations,
// RFC 9457 error decoding, and bounded retries on 429/502/503/504.
func (c *Client) Request(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	if c.apiKey == "" {
		return errors.New("impulsecompute: API key is required (set Config.APIKey or IMPULSE_COMPUTE_KEY)")
	}
	fullURL := c.baseURL + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	var rawBody []byte
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("impulsecompute: marshal body: %w", err)
		}
	}
	upper := strings.ToUpper(method)
	isMutation := upper == http.MethodPost || upper == http.MethodPut || upper == http.MethodPatch || upper == http.MethodDelete
	idemKey := ""
	if isMutation {
		idemKey = newIdempotencyKey()
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		var rdr io.Reader
		if rawBody != nil {
			rdr = bytes.NewReader(rawBody)
		}
		req, err := http.NewRequestWithContext(ctx, upper, fullURL, rdr)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "impulsecompute-go/"+Version)
		if rawBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if attempt < c.maxRetries && ctx.Err() == nil {
				time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
				continue
			}
			return err
		}
		respBytes, rerr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		_ = resp.Body.Close()
		if rerr != nil {
			return rerr
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
				if err := json.Unmarshal(respBytes, out); err != nil {
					return fmt.Errorf("impulsecompute: decode response: %w", err)
				}
			}
			return nil
		}
		apiErr := &APIError{Status: resp.StatusCode, Detail: strings.TrimSpace(string(respBytes))}
		_ = json.Unmarshal(respBytes, apiErr)
		apiErr.Status = resp.StatusCode
		lastErr = apiErr
		retryable := apiErr.Retryable || resp.StatusCode == 429 || resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504
		if retryable && attempt < c.maxRetries && ctx.Err() == nil {
			time.Sleep(time.Duration(attempt+1) * 250 * time.Millisecond)
			continue
		}
		return apiErr
	}
	return lastErr
}

// ---- Environment, Usage, Regions & Operations ----

func (c *Client) GetEnvironment(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/environment", nil, nil, &out)
}

func (c *Client) GetUsage(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/usage", nil, nil, &out)
}

func (c *Client) ListRegions(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/regions", nil, nil, &out)
}

func (c *Client) GetOperation(ctx context.Context, opID string) (map[string]any, error) {
	seg, err := safeSeg(opID, "operation id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/operations/"+seg, nil, nil, &out)
}

// WaitOperation polls GET /operations/{id} until terminal (succeeded or failed) or ctx ends.
func (c *Client) WaitOperation(ctx context.Context, opID string, pollInterval time.Duration) (map[string]any, error) {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	for {
		op, err := c.GetOperation(ctx, opID)
		if err != nil {
			return nil, err
		}
		state, _ := op["state"].(string)
		if state == "succeeded" || state == "failed" {
			return op, nil
		}
		select {
		case <-ctx.Done():
			return op, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// ---- Services, Slots, Canary, Deployments, Metrics, Issues & Vulnerabilities ----

func (c *Client) ListServices(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/services", nil, nil, &out)
}

func (c *Client) GetService(ctx context.Context, service string) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/services/"+seg, nil, nil, &out)
}

func (c *Client) CreateService(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/services", nil, body, &out)
}

func (c *Client) UpdateService(ctx context.Context, service string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPatch, "/services/"+seg, nil, body, &out)
}

func (c *Client) DeleteService(ctx context.Context, service string) error {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/services/"+seg, nil, nil, nil)
}

func (c *Client) ListDeployments(ctx context.Context, service string) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/services/"+seg+"/deployments", nil, nil, &out)
}

func (c *Client) CreateDeployment(ctx context.Context, service string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/services/"+seg+"/deployments", nil, body, &out)
}

func (c *Client) RollbackDeployment(ctx context.Context, service, deploymentID string) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if strings.TrimSpace(deploymentID) != "" {
		body["deployment"] = strings.TrimSpace(deploymentID)
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/services/"+seg+"/actions/rollback", nil, body, &out)
}

func (c *Client) GetServiceSlots(ctx context.Context, service string) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/services/"+seg+"/slots", nil, nil, &out)
}

func (c *Client) PromoteStagingSlot(ctx context.Context, service string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	if body == nil {
		body = map[string]any{"strategy": "all_at_once"}
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/services/"+seg+"/slots/staging/promote", nil, body, &out)
}

func (c *Client) UpdateStagingSlot(ctx context.Context, service string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPatch, "/services/"+seg+"/slots/staging", nil, body, &out)
}

func (c *Client) ClearStagingSlot(ctx context.Context, service string) error {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/services/"+seg+"/slots/staging", nil, nil, nil)
}

func (c *Client) SetServiceCanary(ctx context.Context, service string, weight int, deploymentID string) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	body := map[string]any{"weight": weight}
	if deploymentID != "" {
		body["deployment_id"] = deploymentID
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/services/"+seg+"/canary", nil, body, &out)
}

func (c *Client) GetServiceMetrics(ctx context.Context, service, rng, slot string) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if rng != "" {
		q.Set("range", rng)
	}
	if slot != "" {
		q.Set("slot", slot)
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/services/"+seg+"/metrics", q, nil, &out)
}

func (c *Client) ListServiceIssues(ctx context.Context, service, state string, limit int) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if state != "" {
		q.Set("state", state)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/services/"+seg+"/issues", q, nil, &out)
}

func (c *Client) ListVulnerabilities(ctx context.Context, service string) (map[string]any, error) {
	seg, err := safeSeg(service, "service")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/services/"+seg+"/vulnerabilities", nil, nil, &out)
}

// ---- Sandboxes, Exec, Checkpoints, Forks, Desktop & Templates ----

func (c *Client) ListSandboxes(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/sandboxes", nil, nil, &out)
}

func (c *Client) GetSandbox(ctx context.Context, sandbox string) (map[string]any, error) {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/sandboxes/"+seg, nil, nil, &out)
}

func (c *Client) CreateSandbox(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/sandboxes", nil, body, &out)
}

func (c *Client) DestroySandbox(ctx context.Context, sandbox string) error {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/sandboxes/"+seg, nil, nil, nil)
}

func (c *Client) PauseSandbox(ctx context.Context, sandbox string) (map[string]any, error) {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/sandboxes/"+seg+"/actions/suspend", nil, map[string]any{}, &out)
}

func (c *Client) ResumeSandbox(ctx context.Context, sandbox string) (map[string]any, error) {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/sandboxes/"+seg+"/actions/resume", nil, map[string]any{}, &out)
}

func (c *Client) ExecSandbox(ctx context.Context, sandbox string, command []string, wait bool, timeoutSeconds int) (map[string]any, error) {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return nil, err
	}
	body := map[string]any{"command": command, "wait": wait}
	if timeoutSeconds > 0 {
		body["timeout_seconds"] = timeoutSeconds
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/sandboxes/"+seg+"/exec", nil, body, &out)
}

func (c *Client) CreateCheckpoint(ctx context.Context, sandbox, name, description string) (map[string]any, error) {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if name != "" {
		body["name"] = name
	}
	if description != "" {
		body["description"] = description
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/sandboxes/"+seg+"/checkpoints", nil, body, &out)
}

func (c *Client) RestoreCheckpoint(ctx context.Context, sandbox, checkpoint string) (map[string]any, error) {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return nil, err
	}
	cseg, err := safeSeg(checkpoint, "checkpoint")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/sandboxes/"+seg+"/checkpoints/"+cseg+"/actions/restore", nil, map[string]any{}, &out)
}

func (c *Client) ForkSandbox(ctx context.Context, sandbox string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(sandbox, "sandbox")
	if err != nil {
		return nil, err
	}
	if body == nil {
		body = map[string]any{}
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/sandboxes/"+seg+"/actions/fork", nil, body, &out)
}

func (c *Client) ListTemplates(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/templates", nil, nil, &out)
}

// ---- Volumes, Env/Secrets, Firewall Policies, Domains, Grants, SSH Keys & Alerts ----

func (c *Client) ListVolumes(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/volumes", nil, nil, &out)
}

func (c *Client) CreateVolume(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/volumes", nil, body, &out)
}

func (c *Client) DeleteVolume(ctx context.Context, volume string) error {
	seg, err := safeSeg(volume, "volume")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/volumes/"+seg, nil, nil, nil)
}

func (c *Client) ListEnvVars(ctx context.Context, scope string) (map[string]any, error) {
	q := url.Values{}
	if scope != "" {
		q.Set("scope", scope)
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/env", q, nil, &out)
}

func (c *Client) SetEnvVar(ctx context.Context, name string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(name, "env var name")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPut, "/env/"+seg, nil, body, &out)
}

func (c *Client) DeleteEnvVar(ctx context.Context, name, scope string) error {
	seg, err := safeSeg(name, "env var name")
	if err != nil {
		return err
	}
	q := url.Values{}
	if scope != "" {
		q.Set("scope", scope)
	}
	return c.Request(ctx, http.MethodDelete, "/env/"+seg, q, nil, nil)
}

func (c *Client) ListFirewallPolicies(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/firewall-policies", nil, nil, &out)
}

func (c *Client) PutFirewallPolicy(ctx context.Context, name string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(name, "firewall policy")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPut, "/firewall-policies/"+seg, nil, body, &out)
}

func (c *Client) DeleteFirewallPolicy(ctx context.Context, name string) error {
	seg, err := safeSeg(name, "firewall policy")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/firewall-policies/"+seg, nil, nil, nil)
}

func (c *Client) ListDomains(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/domains", nil, nil, &out)
}

func (c *Client) AddDomain(ctx context.Context, hostname, service string) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/domains", nil, map[string]any{"hostname": hostname, "service": service}, &out)
}

func (c *Client) RemoveDomain(ctx context.Context, domain string) error {
	seg, err := safeSeg(domain, "domain")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/domains/"+seg, nil, nil, nil)
}

func (c *Client) ListGrants(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/grants", nil, nil, &out)
}

func (c *Client) CreateGrant(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/grants", nil, body, &out)
}

func (c *Client) DeleteGrant(ctx context.Context, grant string) error {
	seg, err := safeSeg(grant, "grant")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/grants/"+seg, nil, nil, nil)
}

func (c *Client) ListSSHKeys(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/ssh-keys", nil, nil, &out)
}

func (c *Client) AddSSHKey(ctx context.Context, name, publicKey string) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/ssh-keys", nil, map[string]any{"name": name, "public_key": publicKey}, &out)
}

func (c *Client) DeleteSSHKey(ctx context.Context, key string) error {
	seg, err := safeSeg(key, "ssh key")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/ssh-keys/"+seg, nil, nil, nil)
}

func (c *Client) ListAlerts(ctx context.Context, state string) (map[string]any, error) {
	q := url.Values{}
	if state != "" {
		q.Set("state", state)
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/alerts", q, nil, &out)
}

// ---- Ephemeral Firecracker GitHub Actions CI Runners ----

func (c *Client) ListRunnerPools(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/runners/pools", nil, nil, &out)
}

func (c *Client) CreateRunnerPool(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodPost, "/runners/pools", nil, body, &out)
}

func (c *Client) UpdateRunnerPool(ctx context.Context, pool string, body map[string]any) (map[string]any, error) {
	seg, err := safeSeg(pool, "runner pool")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodPatch, "/runners/pools/"+seg, nil, body, &out)
}

func (c *Client) DeleteRunnerPool(ctx context.Context, pool string) error {
	seg, err := safeSeg(pool, "runner pool")
	if err != nil {
		return err
	}
	return c.Request(ctx, http.MethodDelete, "/runners/pools/"+seg, nil, nil, nil)
}

func (c *Client) ListRunnerJobs(ctx context.Context, pool, state string, limit int) (map[string]any, error) {
	q := url.Values{}
	if pool != "" {
		q.Set("pool", pool)
	}
	if state != "" {
		q.Set("state", state)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/runners/jobs", q, nil, &out)
}

func (c *Client) GetRunnerSavings(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.Request(ctx, http.MethodGet, "/runners/savings", nil, nil, &out)
}
