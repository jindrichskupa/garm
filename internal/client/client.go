package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jindrichskupa/garm/internal/provider"
	"github.com/jindrichskupa/garm/internal/server"
	"github.com/jindrichskupa/garm/internal/session"
)

// APIError represents a structured HTTP error response from garmd.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return http.StatusText(e.StatusCode)
}

// AdminClient communicates with garmd over the admin Unix socket.
type AdminClient struct {
	socketPath string
	httpClient *http.Client
}

// NewAdmin creates an AdminClient bound to admin.sock.
func NewAdmin(socketPath string) *AdminClient {
	return &AdminClient{
		socketPath: socketPath,
		httpClient: unixHTTPClient(socketPath, 0),
	}
}

func (c *AdminClient) Status(ctx context.Context) (*server.StatusResponse, error) {
	var out server.StatusResponse
	if err := c.doJSON(ctx, http.MethodGet, "/admin/v1/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *AdminClient) Profiles(ctx context.Context) ([]provider.ProfileMeta, error) {
	var out []provider.ProfileMeta
	if err := c.doJSON(ctx, http.MethodGet, "/admin/v1/profiles", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *AdminClient) ListSessions(ctx context.Context) ([]*session.Session, error) {
	var out []*session.Session
	if err := c.doJSON(ctx, http.MethodGet, "/admin/v1/sessions", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *AdminClient) CreateSession(ctx context.Context, req server.CreateSessionRequest) (*server.CreateSessionResponse, error) {
	var out server.CreateSessionResponse
	if err := c.doJSON(ctx, http.MethodPost, "/admin/v1/sessions", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *AdminClient) DeleteSession(ctx context.Context, ref string) (*session.Session, error) {
	var out session.Session
	if err := c.doJSON(ctx, http.MethodDelete, "/admin/v1/sessions/"+url.PathEscape(ref), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *AdminClient) Grant(ctx context.Context, ref string, req server.GrantRequest) (*server.GrantResponse, error) {
	var out server.GrantResponse
	if err := c.doJSON(ctx, http.MethodPost, "/admin/v1/sessions/"+url.PathEscape(ref)+"/grant", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *AdminClient) Revoke(ctx context.Context, ref, target string) (*session.Session, error) {
	var out session.Session
	if err := c.doJSON(ctx, http.MethodPost, "/admin/v1/sessions/"+url.PathEscape(ref)+"/revoke", server.RevokeRequest{Target: target}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *AdminClient) Pause(ctx context.Context, ref string, paused *bool) (*session.Session, error) {
	var out session.Session
	if err := c.doJSON(ctx, http.MethodPost, "/admin/v1/sessions/"+url.PathEscape(ref)+"/pause", server.PauseRequest{Paused: paused}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *AdminClient) ListAsks(ctx context.Context) ([]session.PendingAsk, error) {
	var out []session.PendingAsk
	if err := c.doJSON(ctx, http.MethodGet, "/admin/v1/asks", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *AdminClient) ResolveAsk(ctx context.Context, askID string, req server.ResolveAskRequest) (*session.PendingAsk, error) {
	var out session.PendingAsk
	if err := c.doJSON(ctx, http.MethodPost, "/admin/v1/asks/"+url.PathEscape(askID), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *AdminClient) Logs(ctx context.Context, limit int) ([]session.AuditEvent, error) {
	path := fmt.Sprintf("/admin/v1/logs?limit=%d", limit)
	var out []session.AuditEvent
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Reload triggers an immediate live config reload on garmd.
func (c *AdminClient) Reload(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/admin/v1/reload", nil, nil)
}

// StreamLogs streams audit events as NDJSON from garmd until ctx is canceled.
func (c *AdminClient) StreamLogs(ctx context.Context, limit int, fn func(session.AuditEvent) error) error {
	path := fmt.Sprintf("/admin/v1/logs?follow=1&limit=%d", limit)
	return c.streamEvents(ctx, path, fn)
}

// StreamEvents streams live audit events (without historical replay) until ctx is canceled.
func (c *AdminClient) StreamEvents(ctx context.Context, fn func(session.AuditEvent) error) error {
	return c.streamEvents(ctx, "/admin/v1/events", fn)
}

func (c *AdminClient) streamEvents(ctx context.Context, path string, fn func(session.AuditEvent) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://garm.local"+path, nil)
	if err != nil {
		return err
	}
	// Use a dedicated non-keepalive client for long-lived NDJSON streams so it never
	// interferes with RPC connection pooling or leaves speculative idle sockets open.
	streamClient := unixHTTPClient(c.socketPath, 0)
	if tr, ok := streamClient.Transport.(*http.Transport); ok {
		tr.DisableKeepAlives = true
	}
	resp, err := streamClient.Do(req)
	if err != nil {
		return fmt.Errorf("connect to garmd (%s): %w", c.socketPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return parseAPIError(resp)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev session.AuditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if err := fn(ev); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func (c *AdminClient) doJSON(ctx context.Context, method, path string, body any, dst any) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://garm.local"+path, bodyReader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach garmd at %s (is `garm serve` running?): %w", c.socketPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return parseAPIError(resp)
	}
	if dst != nil {
		err = json.NewDecoder(resp.Body).Decode(dst)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// AgentClient fetches credentials from the Agent Plane (Unix socket preferred, loopback HTTP fallback).
type AgentClient struct {
	socketPath string
	httpAddr   string
	token      string
}

// NewAgent creates an AgentClient from GARM_SOCKET, GARM_ADDR, and GARM_TOKEN.
func NewAgent(socketPath, httpAddr, token string) *AgentClient {
	return &AgentClient{
		socketPath: strings.TrimSpace(socketPath),
		httpAddr:   strings.TrimSpace(httpAddr),
		token:      strings.TrimSpace(token),
	}
}

// FetchCredential calls GET /v1/{provider}/{profile} and returns raw credential JSON bytes.
func (c *AgentClient) FetchCredential(ctx context.Context, prov, profile string) ([]byte, error) {
	return c.FetchCredentialWithResource(ctx, prov, profile, "")
}

// FetchCredentialWithResource calls GET /v1/{provider}/{profile}[?resource=...] and returns raw JSON bytes.
func (c *AgentClient) FetchCredentialWithResource(ctx context.Context, prov, profile, resource string) ([]byte, error) {
	if c.token == "" {
		return nil, errors.New("GARM_TOKEN is not set (run commands via `garm run`)")
	}
	if c.socketPath == "" && c.httpAddr == "" {
		return nil, errors.New("neither GARM_SOCKET nor GARM_ADDR is set")
	}

	path := fmt.Sprintf("/v1/%s/%s", url.PathEscape(prov), url.PathEscape(profile))
	if res := strings.TrimSpace(resource); res != "" {
		path += "?resource=" + url.QueryEscape(res)
	}

	var unixErr error
	if c.socketPath != "" {
		hc := unixHTTPClient(c.socketPath, 0)
		data, status, err := c.fetchOnce(ctx, hc, "http://garm.local"+path)
		if err == nil {
			return data, nil
		}
		// Only fall back to HTTP on transport failure, NOT on explicit HTTP 4xx/5xx from garmd.
		if status != 0 {
			return nil, err
		}
		unixErr = err
	}

	if c.httpAddr != "" {
		base := c.httpAddr
		if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			base = "http://" + base
		}
		base = strings.TrimRight(base, "/")
		hc := &http.Client{}
		data, _, err := c.fetchOnce(ctx, hc, base+path)
		if err == nil {
			return data, nil
		}
		if unixErr != nil {
			return nil, fmt.Errorf("agent socket failed (%v); agent HTTP failed (%w)", unixErr, err)
		}
		return nil, err
	}

	return nil, unixErr
}

func (c *AgentClient) fetchOnce(ctx context.Context, hc *http.Client, targetURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return nil, resp.StatusCode, parseAPIError(resp)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return data, resp.StatusCode, nil
}

func parseAPIError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var apiErr server.ErrorResponse
	if err := json.Unmarshal(body, &apiErr); err == nil && apiErr.Error != "" {
		return &APIError{StatusCode: resp.StatusCode, Message: apiErr.Error}
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = resp.Status
	}
	return &APIError{StatusCode: resp.StatusCode, Message: msg}
}

func unixHTTPClient(socketPath string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}
