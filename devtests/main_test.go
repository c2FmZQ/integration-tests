package integration_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c2FmZQ/ech"
	"github.com/c2FmZQ/ech/dns"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

const (
	chromeWS = "ws://headless-shell:9222"
)

func TestHTTPS(t *testing.T) {
	to := time.After(10 * time.Second)
	for _, h := range []struct {
		url  string
		code int
	}{
		{"https://www.example.com", 200},
		{"https://www.example.com/foo/", 403},
		{"https://ssh.example.com", 403},
		// Exempt from SSO, served by sshterm-server.
		{"https://ssh.example.com/ssh.webmanifest", 200},
		{"https://photos.example.com", 200},
		{"https://c2fmzq.org", 200},
		{"https://mock-backend.example.com", 403},
		{"https://pki.example.com", 403},
	} {
		for {
			resp, err := http.Get(h.url)
			if err == nil && resp.StatusCode == h.code {
				break
			}
			var code int
			if resp != nil {
				code = resp.StatusCode
			}
			t.Logf("Waiting for %s [err:%v, code:%d]", h.url, err, code)
			select {
			case <-to:
				t.Fatalf("not ready: %s", h.url)
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
}

func TestPhotos(t *testing.T) {
	// create context
	ctx, cancel := chromedp.NewRemoteAllocator(t.Context(), chromeWS)
	defer cancel()

	ctx, cancel = chromedp.NewContext(ctx, chromedp.WithLogf(t.Logf))
	defer cancel()

	clearCookies(t, ctx)

	username := "test@example.com"
	password := "password"

	runWithTimeout := func(timeout time.Duration, tasks ...chromedp.Action) {
		t.Helper()
		taskCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := chromedp.Run(taskCtx, tasks...); err != nil {
			dumpPageContent(t, ctx)
			t.Fatalf("chromedp.Run failed: %v", err)
		}
	}

	t.Logf("Starting registration flow")
	runWithTimeout(30*time.Second,
		chromedp.Navigate(`https://photos.example.com`),
	)

	runWithTimeout(10*time.Second,
		chromedp.WaitVisible(`#skip-passphrase-button`, chromedp.ByQuery),
		chromedp.WaitEnabled(`#skip-passphrase-button`, chromedp.ByQuery),
		chromedp.Click(`#skip-passphrase-button`, chromedp.ByQuery),
		chromedp.WaitVisible(`button.prompt-confirm-button`, chromedp.ByQuery),
		chromedp.Click(`button.prompt-confirm-button`, chromedp.ByQuery),
	)

	runWithTimeout(60*time.Second,
		chromedp.WaitVisible(`#register-tab`, chromedp.ByQuery),
		chromedp.Click(`#register-tab`, chromedp.ByQuery),
		chromedp.SetValue(`input[name=email]`, username, chromedp.ByQuery),
		chromedp.SetValue(`input[name=password]`, password, chromedp.ByQuery),
		chromedp.SetValue(`input[name=password2]`, password, chromedp.ByQuery),
		chromedp.Click(`#login-button`, chromedp.ByQuery),
		chromedp.WaitVisible(`#gallery`, chromedp.ByQuery),
	)
	t.Logf("Finished registration flow")

	t.Logf("Starting upload flow")
	runWithTimeout(30*time.Second,
		chromedp.WaitVisible(`#add-button`, chromedp.ByQuery),
		chromedp.Click(`#add-button`, chromedp.ByQuery),
		chromedp.WaitVisible(`#menu-upload-files`, chromedp.ByQuery),
		chromedp.Click(`#menu-upload-files`, chromedp.ByQuery),
		chromedp.WaitVisible(`#upload-file-input`, chromedp.ByQuery),
		chromedp.SetUploadFiles(`#upload-file-input`, []string{"/test.jpg"}),
		chromedp.WaitVisible(`.upload-file-list-upload-button`, chromedp.ByQuery),
		chromedp.Click(`.upload-file-list-upload-button`, chromedp.ByQuery),
		chromedp.WaitVisible(`img[alt="test.jpg"]`, chromedp.ByQuery),
	)
	t.Logf("Finished upload flow")

	t.Logf("Starting login flow")
	runWithTimeout(30*time.Second,
		chromedp.Navigate(`https://c2fmzq.org/pwa`),
	)

	t.Logf("Setting a passphrase")
	runWithTimeout(10*time.Second,
		chromedp.WaitVisible(`#passphrase-input`, chromedp.ByQuery),
		chromedp.SetValue(`#passphrase-input`, "foo", chromedp.ByQuery),
		chromedp.SetValue(`#passphrase-input2`, "foo", chromedp.ByQuery),
		chromedp.Click(`#set-passphrase-button`, chromedp.ByQuery),
	)

	t.Logf("Logging in")
	runWithTimeout(60*time.Second,
		chromedp.WaitVisible(`input[name=email]`, chromedp.ByQuery),
		chromedp.SetValue(`input[name=email]`, username, chromedp.ByQuery),
		chromedp.SetValue(`input[name=password]`, password, chromedp.ByQuery),
		chromedp.SetValue(`input[name=server]`, "https://photos.example.com/", chromedp.ByQuery),
		chromedp.Click(`#login-button`, chromedp.ByQuery),
		chromedp.WaitVisible(`#gallery img[alt="test.jpg"]`, chromedp.ByQuery),
	)
	t.Logf("Finished login flow")
}

// TestSSHTerm connects to mock-ssh-server with sshterm, through
// sshterm-server's built-in jump host. bob@example.com is a member of the
// ssh-users group, so his certificate has the group:ssh-users principal that
// the jump host's authorized_keys requires.
func TestSSHTerm(t *testing.T) {
	sshtermAutoConnect(t, "bob@example.com", func(t *testing.T, term string) bool {
		if !strings.Contains(term, "Hello bob@example.com") {
			return false
		}
		for _, want := range []string{
			"[1] Connecting bob@example.com@ssh.example.com-wss",
			"[2] Connecting bob@example.com@mock-ssh-server.example.com",
		} {
			if !strings.Contains(term, want) {
				t.Errorf("Terminal doesn't contain %q", want)
			}
		}
		return true
	})
}

// TestSSHTermJumpHostDenied checks that the jump host rejects a user whose
// certificate doesn't have the group:ssh-users principal. tlsproxy lets
// alice@example.com use sshterm and get a certificate, so the access control
// is the jump host's.
func TestSSHTermJumpHostDenied(t *testing.T) {
	sshtermAutoConnect(t, "alice@example.com", func(t *testing.T, term string) bool {
		if !strings.Contains(term, "Goodbye") {
			return false
		}
		if want := "[1] Connecting bob@example.com@ssh.example.com-wss"; !strings.Contains(term, want) {
			t.Errorf("Terminal doesn't contain %q", want)
		}
		if want := "unable to authenticate"; !strings.Contains(term, want) {
			t.Errorf("Terminal doesn't contain %q", want)
		}
		for _, notWant := range []string{"[2] Connecting", "Hello"} {
			if strings.Contains(term, notWant) {
				t.Errorf("Terminal contains %q", notWant)
			}
		}
		return true
	})
}

// recordTerminalOutput keeps everything that sshterm writes to its xterm.js
// terminals in window.__terminalOutput, without escape sequences. The
// terminal's content can't be used: when the connection ends, sshterm removes
// the terminal, sometimes before the last lines are rendered.
const recordTerminalOutput = `(() => {
  if (location.hostname !== 'ssh.example.com') return;
  window.__terminalOutput = '';
  const decoder = new TextDecoder();
  import('/xterm.mjs').then(m => {
    const write = m.Terminal.prototype.write;
    m.Terminal.prototype.write = function(data, callback) {
      const s = typeof data === 'string' ? data : decoder.decode(data, {stream: true});
      window.__terminalOutput = (window.__terminalOutput + s.replace(/\x1b\[[0-?]*[ -\/]*[@-~]/g, '').replaceAll('\r', '')).slice(-65536);
      return write.call(this, data, callback);
    };
  });
})();`

// sshtermAutoConnect logs in to https://ssh.example.com as id, where sshterm
// connects to mock-ssh-server with the autoConnect settings of
// testdata/sshterm-config.json. It calls done with the terminal output until
// done returns true.
func sshtermAutoConnect(t *testing.T, id string, done func(t *testing.T, term string) bool) {
	t.Helper()
	ctx, cancel := chromedp.NewRemoteAllocator(t.Context(), chromeWS)
	defer cancel()

	ctx, cancel = chromedp.NewContext(ctx, chromedp.WithLogf(t.Logf))
	defer cancel()
	// Start the browser, and then use a new browser context so that keys
	// and certificates stored by other tests aren't used.
	if err := chromedp.Run(ctx); err != nil {
		t.Fatalf("chromedp.Run: %v", err)
	}
	ctx, cancel = chromedp.NewContext(ctx, chromedp.WithNewBrowserContext())
	defer cancel()

	// The overall timeout must be longer than the deadline below, so that
	// the page content can still be dumped when the deadline is reached.
	ctx, cancel = context.WithTimeout(ctx, time.Minute)
	defer cancel()
	deadline := time.After(30 * time.Second)

	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, err := page.AddScriptToEvaluateOnNewDocument(recordTerminalOutput).Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("AddScriptToEvaluateOnNewDocument: %v", err)
	}

	url := "https://ssh.example.com"
	if err := navigateWithSSO(t, ctx, id, url); err != nil {
		dumpPageContent(t, ctx)
		t.Fatalf("navigate(%s): %v", url, err)
	}
	var termContent string
	for {
		select {
		case <-deadline:
			dumpPageContent(t, ctx)
			t.Fatalf("Unexpected terminal output: %q", termContent)
		case <-time.After(500 * time.Millisecond):
		}

		if err := chromedp.Run(ctx,
			chromedp.Evaluate(`(window.__terminalOutput || '').trim()`, &termContent),
		); err != nil {
			dumpPageContent(t, ctx)
			t.Fatalf("Failed to get terminal content: %v", err)
		}
		t.Logf("terminal output:\n%s", termContent)
		if done(t, termContent) {
			return
		}
	}
}

func TestSSO(t *testing.T) {
	ctx, cancel := chromedp.NewRemoteAllocator(t.Context(), chromeWS)
	defer cancel()

	ctx, cancel = chromedp.NewContext(ctx, chromedp.WithLogf(t.Logf))
	defer cancel()

	ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	clearCookies(t, ctx)
	id := "bob@example.com"
	navigateContains(t, ctx, "", "https://www.example.com/", "Hello")
	navigateContains(t, ctx, id, "https://www.example.com/foo/", "sso only")
	navigateContains(t, ctx, id, "https://www.example.com/.sso/", id)
	navigateContains(t, ctx, id, "https://mock-backend.example.com/", id)
}

func TestECH(t *testing.T) {
	resolver, err := ech.NewResolver("https://doh.example.com/dns-query")
	if err != nil {
		t.Fatalf("ech.NewResolver: %v", err)
	}
	transport := ech.NewTransport()
	transport.Resolver = resolver
	transport.Dialer.RequireECH = true

	client := &http.Client{
		Transport: transport,
	}
	resp, err := client.Get("https://photos.example.com/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Body.Close()
	if got, want := resp.TLS.ECHAccepted, true; got != want {
		t.Errorf("ECHAccepted = %v, want %v", got, want)
	}
}

func TestDoH(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	msg := &dns.Message{
		Question: []dns.Question{
			{
				Name:  "doh.example.com",
				Type:  dns.RRType("HTTPS"),
				Class: 1, // IN
			},
		},
	}
	packed := msg.Bytes()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://doh.example.com/dns-query", bytes.NewReader(packed))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}

	respMsg, err := dns.DecodeMessage(body)
	if err != nil {
		t.Fatalf("DecodeMessage: %v", err)
	}

	if len(respMsg.Answer) == 0 {
		t.Fatalf("len(Answer) = 0, want > 0")
	}
	foundIP := false
	foundHTTPS := false
	for _, answer := range respMsg.Answer {
		if ip, ok := answer.Data.(net.IP); ok {
			if answer.Name != "doh.example.com" {
				t.Errorf("A.Name = %q, want %q", answer.Name, "doh.example.com")
			}
			t.Logf("Got IP %s", ip)
			foundIP = true
		}
		if _, ok := answer.Data.(dns.HTTPS); ok {
			if answer.Name != "doh.example.com" {
				t.Errorf("HTTPS.Name = %q, want %q", answer.Name, "doh.example.com")
			}
			foundHTTPS = true
		}
	}
	if !foundHTTPS {
		t.Error("No HTTPS record found in answer")
	}
	if !foundIP {
		t.Error("No A or AAAA record found in answer")
	}
}
