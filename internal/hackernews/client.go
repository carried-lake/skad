package hackernews

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/time/rate"
)

const baseURL = "https://hacker-news.firebaseio.com/v0"

const (
	defaultRPS = 5
	maxRetries = 3
)

type Client struct {
	httpClient *http.Client
	limiter    *rate.Limiter
	searchURL  string
}

func NewClient(rps float64) *Client {
	if rps <= 0 {
		rps = defaultRPS
	}
	return &Client{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		limiter:    rate.NewLimiter(rate.Limit(rps), 1),
		searchURL:  searchBaseURL,
	}
}

func (c *Client) GetIDs(ctx context.Context, categoria string) ([]int, error) {
	resp, err := c.do(ctx, fmt.Sprintf("%s/%sstories.json", baseURL, categoria))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hackernews: estado %d", resp.StatusCode)
	}

	var ids []int
	if err := json.NewDecoder(resp.Body).Decode(&ids); err != nil {
		return nil, err
	}
	return ids, nil
}

func (c *Client) GetItem(ctx context.Context, id int) (*Item, error) {
	var item Item
	var lastErr error

	for attempt := 0; attempt < maxRetries; attempt++ {
		resp, err := c.do(ctx, fmt.Sprintf("%s/item/%d.json", baseURL, id))
		if err != nil {
			lastErr = err
		} else {
			func() {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
					lastErr = fmt.Errorf("hackernews: estado %d", resp.StatusCode)
					return
				}
				if resp.StatusCode != http.StatusOK {
					lastErr = fmt.Errorf("hackernews: estado %d", resp.StatusCode)
					return
				}
				lastErr = json.NewDecoder(resp.Body).Decode(&item)
			}()
		}

		if lastErr == nil {
			return &item, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt == maxRetries-1 {
			break
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(1<<attempt) * time.Second):
		}
	}

	return nil, lastErr
}

func (c *Client) do(ctx context.Context, url string) (*http.Response, error) {
	if err := c.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.httpClient.Do(req)
}
