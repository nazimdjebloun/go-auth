package handler

import (
	"strings"
	"testing"
)

func renderCookieRedirect(t *testing.T, url string) string {
	t.Helper()
	var b strings.Builder
	if err := cookieRedirectPage.Execute(&b, url); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestCookieRedirectPageKeepsAnOrdinaryURLUsable(t *testing.T) {
	page := renderCookieRedirect(t, "https://app.example.com/auth/callback?step=authenticated")
	if !strings.Contains(page, `window.location.replace("https://app.example.com/auth/callback?step=authenticated")`) {
		t.Fatalf("script redirect missing or mangled:\n%s", page)
	}
	if !strings.Contains(page, `<a href="https://app.example.com/auth/callback?step=authenticated">`) {
		t.Fatalf("noscript link missing or mangled:\n%s", page)
	}
}

// Go's %q quoting, used before, left "</script>" intact inside the script
// and relied on backslash escapes that an HTML attribute does not honor.
func TestCookieRedirectPageEscapesHostileURLs(t *testing.T) {
	for _, url := range []string{
		`https://app.example.com/cb?x=</script><script>alert(1)</script>`,
		`https://app.example.com/cb?x="><img src=x onerror=alert(1)>`,
		`https://app.example.com/cb?x=<!--`,
	} {
		page := renderCookieRedirect(t, url)
		for _, forbidden := range []string{"<script>alert", "<img", "onerror=alert(1)>", "<!--"} {
			if strings.Contains(page, forbidden) {
				t.Errorf("URL %q put %q into the page:\n%s", url, forbidden, page)
			}
		}
		if strings.Count(page, "<script>") != 1 || strings.Count(page, "</script>") != 1 {
			t.Errorf("URL %q changed the page's script structure:\n%s", url, page)
		}
	}

	page := renderCookieRedirect(t, "javascript:alert(1)")
	if strings.Contains(page, `href="javascript:`) {
		t.Errorf("javascript: URL reached the link:\n%s", page)
	}
}
