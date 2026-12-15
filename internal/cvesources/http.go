package cvesources

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTimeout = 20 * time.Second
	maxBodyBytes   = 8 << 20
	maxAttempts    = 3
	maxRetryWait   = 30 * time.Second
)

// retryHTTP ejecuta GET y reintenta solo ante 429 o 5xx, con backoff acotado.
func retryHTTP(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	var lastErr error
	wait := 500 * time.Millisecond

	for attempt := 0; attempt < maxAttempts; attempt++ {
		body, retryAfter, status, err := doGET(ctx, client, url)
		if err == nil {
			return body, nil
		}
		lastErr = err

		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if status != 0 && status != http.StatusTooManyRequests && status < 500 {
			return nil, err
		}
		if attempt == maxAttempts-1 {
			break
		}

		delay := wait
		if retryAfter > 0 {
			delay = min(retryAfter, maxRetryWait)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
		case <-time.After(delay):
		}
		wait *= 2
	}
	return nil, lastErr
}

func doGET(ctx context.Context, client *http.Client, url string) ([]byte, time.Duration, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, 0, resp.StatusCode, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseRetryAfter(resp.Header.Get("Retry-After")), resp.StatusCode,
			fmt.Errorf("%w: estado %d en %s", ErrUnavailable, resp.StatusCode, url)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, 0, resp.StatusCode, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return body, 0, resp.StatusCode, nil
}

func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		if wait := time.Until(at); wait > 0 {
			return wait
		}
	}
	return 0
}

func httpClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &http.Client{Timeout: timeout}
}

func joinURL(base, path string) string {
	return strings.TrimRight(base, "/") + path
}
