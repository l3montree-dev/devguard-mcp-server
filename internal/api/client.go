package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const userAgent = "devguard-mcp-server"

// Client abstracts all HTTP communication with the DevGuard API.
type Client interface {
	Get(ctx context.Context, path string) ([]byte, error)
	Post(ctx context.Context, path string, body any) ([]byte, error)
}

type httpClient struct {
	baseURL string
	pat     string
	http    *http.Client
	logger  *slog.Logger
}

func NewClient(baseURL, pat string, logger *slog.Logger) Client {
	return &httpClient{
		baseURL: baseURL,
		pat:     pat,
		http:    &http.Client{Timeout: 30 * time.Second},
		logger:  logger,
	}
}

func (c *httpClient) Get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	return c.do(req)
}

func (c *httpClient) Post(ctx context.Context, path string, body any) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	return c.do(req)
}

func (c *httpClient) do(req *http.Request) ([]byte, error) {
	if err := signRequest(c.pat, req); err != nil {
		return nil, fmt.Errorf("sign request: %w", err)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

// Get is a typed helper: fetches path and decodes JSON into T.
func Get[T any](ctx context.Context, c Client, path string) (*T, error) {
	data, err := c.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	var result T
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// Post is a typed helper: posts body and decodes JSON response into T.
func Post[T any](ctx context.Context, c Client, path string, body any) (*T, error) {
	data, err := c.Post(ctx, path, body)
	if err != nil {
		return nil, err
	}
	var result T
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}

// GetAllPages fetches every page of a DevGuard paged list endpoint.
// basePath may already contain query parameters (e.g. "?flat=true"); page and
// pageSize are added/overridden. Stops when a page returns fewer than pageSize
// items, or when len(all) >= total (when total > 0).
func GetAllPages[T any](ctx context.Context, c Client, basePath string, pageSize int) ([]T, int64, error) {
	if pageSize <= 0 {
		pageSize = 100
	}

	var all []T
	var total int64
	for page := 1; ; page++ {
		path, err := withPageParams(basePath, page, pageSize)
		if err != nil {
			return nil, 0, err
		}
		paged, err := Get[PagedResponse[T]](ctx, c, path)
		if err != nil {
			return nil, 0, fmt.Errorf("page %d: %w", page, err)
		}
		if page == 1 {
			total = paged.Total
		}
		all = append(all, paged.Data...)

		if len(paged.Data) == 0 {
			break
		}
		if len(paged.Data) < pageSize {
			break
		}
		if total > 0 && int64(len(all)) >= total {
			break
		}
		// Safety valve against runaway APIs that ignore pagination.
		if page > 10000 {
			return nil, total, fmt.Errorf("pagination exceeded 10000 pages for %s", basePath)
		}
	}
	return all, total, nil
}

func withPageParams(basePath string, page, pageSize int) (string, error) {
	pathPart := basePath
	rawQuery := ""
	if i := strings.IndexByte(basePath, '?'); i >= 0 {
		pathPart = basePath[:i]
		rawQuery = basePath[i+1:]
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", fmt.Errorf("parse query: %w", err)
	}
	q.Set("page", fmt.Sprintf("%d", page))
	q.Set("pageSize", fmt.Sprintf("%d", pageSize))
	return pathPart + "?" + q.Encode(), nil
}
