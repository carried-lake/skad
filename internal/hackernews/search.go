package hackernews

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const searchBaseURL = "https://hn.algolia.com/api/v1/search"

const maxSearchResults = 3

// SearchStory es una historia de la búsqueda pública de HN normalizada para
// presentarla como mención de un CVE.
type SearchStory struct {
	ID       int
	Title    string
	URL      string
	Domain   string
	Points   int
	Comments int
	Date     string
}

type searchResponse struct {
	Hits []searchHit `json:"hits"`
}

type searchHit struct {
	ObjectID  string `json:"objectID"`
	Title     string `json:"title"`
	URL       string `json:"url"`
	Points    int    `json:"points"`
	Comments  int    `json:"num_comments"`
	CreatedAt string `json:"created_at"`
}

// SearchStories busca historias que mencionen el CVE en Algolia. Solo conserva
// las que llevan el identificador exacto en título o URL.
func (c *Client) SearchStories(ctx context.Context, cveID string) ([]SearchStory, error) {
	id := strings.ToUpper(strings.TrimSpace(cveID))
	if id == "" {
		return nil, nil
	}

	endpoint := fmt.Sprintf("%s?query=%s&tags=story", c.searchBase(), url.QueryEscape(id))
	resp, err := c.do(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hackernews: estado %d", resp.StatusCode)
	}

	var page searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, err
	}
	return normalizeStories(page.Hits, id), nil
}

func (c *Client) searchBase() string {
	if c.searchURL != "" {
		return c.searchURL
	}
	return searchBaseURL
}

func normalizeStories(hits []searchHit, cveID string) []SearchStory {
	stories := make([]SearchStory, 0, len(hits))
	seen := make(map[int]struct{})

	for _, hit := range hits {
		title := strings.TrimSpace(html.UnescapeString(hit.Title))
		if title == "" {
			continue
		}
		link := strings.TrimSpace(html.UnescapeString(hit.URL))
		if !containsIdentifier(title, cveID) &&
			!containsIdentifier(link, cveID) {
			continue
		}

		id, _ := strconv.Atoi(hit.ObjectID)
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}

		stories = append(stories, SearchStory{
			ID:       id,
			Title:    title,
			URL:      storyURL(link, id),
			Domain:   storyDomain(link, id),
			Points:   hit.Points,
			Comments: hit.Comments,
			Date:     storyDate(hit.CreatedAt),
		})
	}

	sort.SliceStable(stories, func(i, j int) bool {
		if stories[i].Points != stories[j].Points {
			return stories[i].Points > stories[j].Points
		}
		if stories[i].Date != stories[j].Date {
			return stories[i].Date > stories[j].Date
		}
		return stories[i].ID > stories[j].ID
	})
	if len(stories) > maxSearchResults {
		stories = stories[:maxSearchResults]
	}
	return stories
}

// containsIdentifier exige el CVE completo: un dígito extra significa otro id
// (CVE-2026-12345 no es CVE-2026-1234).
func containsIdentifier(text, cveID string) bool {
	upper := strings.ToUpper(text)
	for offset := 0; ; {
		index := strings.Index(upper[offset:], cveID)
		if index < 0 {
			return false
		}
		end := offset + index + len(cveID)
		if end == len(upper) || !isDigit(upper[end]) {
			return true
		}
		offset = end
	}
}

func isDigit(char byte) bool {
	return char >= '0' && char <= '9'
}

// storyDomain usa el host de la URL y cae a news.ycombinator.com en autoposts.
func storyDomain(link string, id int) string {
	if link == "" {
		return "news.ycombinator.com"
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	return parsed.Hostname()
}

func storyDate(created string) string {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if parsed, err := time.Parse(layout, created); err == nil {
			return parsed.UTC().Format("2006-01-02")
		}
	}
	return ""
}

// storyURL resuelve la URL de un autopost cuando Algolia no trae una.
func storyURL(link string, id int) string {
	if link != "" {
		return link
	}
	return fmt.Sprintf("https://news.ycombinator.com/item?id=%d", id)
}
