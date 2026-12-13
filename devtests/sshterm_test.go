package integration_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"golang.org/x/crypto/ssh"
)

const (
	// jumpHostAuthorizedKeys is the authorized_keys file of
	// sshterm-server's built-in jump host. sshterm-server reads it again
	// on every connection.
	jumpHostAuthorizedKeys = "/jump-host/authorized_keys"
	// sshCAURL is where tlsproxy publishes its SSH CA's public key.
	sshCAURL = "https://ssh.example.com/ssh/ca"
	// sshPQCAURL is where tlsproxy publishes the public key of its
	// post-quantum SSH CA, an mldsa44-ed25519 key.
	sshPQCAURL = "https://ssh.example.com/ssh/pq-ca"
)

// TestSSHTerm connects to mock-ssh-server with sshterm, through
// sshterm-server's built-in jump host. bob@example.com is a member of the
// ssh-users group, so his certificate has the group:ssh-users principal that
// the jump host requires.
func TestSSHTerm(t *testing.T) {
	setJumpHostRules(t, `principals="group:ssh-users",permitopen="mock-ssh-server.example.com:22"`)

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
	setJumpHostRules(t, `principals="group:ssh-users",permitopen="mock-ssh-server.example.com:22"`)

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

// TestSSHTermJumpHostPermitOpen checks that the jump host only connects to
// the destinations in permitopen. bob@example.com can use the jump host, but
// not to reach mock-ssh-server.
func TestSSHTermJumpHostPermitOpen(t *testing.T) {
	setJumpHostRules(t, `principals="group:ssh-users",permitopen="other.example.com:22"`)

	sshtermAutoConnect(t, "bob@example.com", func(t *testing.T, term string) bool {
		if !strings.Contains(term, "Goodbye") {
			return false
		}
		for _, want := range []string{
			"Host key for ssh.example.com-wss is trusted.",
			"[2] Connecting bob@example.com@mock-ssh-server.example.com",
			"destination not permitted",
		} {
			if !strings.Contains(term, want) {
				t.Errorf("Terminal doesn't contain %q", want)
			}
		}
		if notWant := "Hello"; strings.Contains(term, notWant) {
			t.Errorf("Terminal contains %q", notWant)
		}
		return true
	})
}

// setJumpHostRules sets the rules of the jump host's authorized_keys file
// for the duration of the test. Each rule is the options of cert-authority
// lines that trust tlsproxy's SSH CAs, e.g.
// principals="group:ssh-users",permitopen="host:22". When the test ends,
// nobody can use the jump host anymore.
func setJumpHostRules(t *testing.T, rules ...string) {
	t.Helper()
	caKeys := []string{sshCAKey(t, sshCAURL), sshCAKey(t, sshPQCAURL)}
	var buf strings.Builder
	buf.WriteString("# Written by " + t.Name() + "\n")
	for _, rule := range rules {
		for _, caKey := range caKeys {
			buf.WriteString("cert-authority," + rule + " " + caKey + "\n")
		}
	}
	writeJumpHostAuthorizedKeys(t, buf.String())
	t.Logf("Jump host authorized_keys:\n%s", buf.String())
	t.Cleanup(func() {
		writeJumpHostAuthorizedKeys(t, "# Written by the tests\n")
	})
}

// sshCAKey returns the public key of the SSH CA at caURL, in
// authorized_keys format, without a comment.
func sshCAKey(t *testing.T, caURL string) string {
	t.Helper()
	resp, err := http.Get(caURL)
	if err != nil {
		t.Fatalf("Get(%q): %v", caURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Get(%q): status %d", caURL, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(body)
	if err != nil {
		t.Fatalf("ParseAuthorizedKey(%q): %v", body, err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// writeJumpHostAuthorizedKeys replaces the jump host's authorized_keys file
// with a rename, so that sshterm-server never reads a partial file.
func writeJumpHostAuthorizedKeys(t *testing.T, content string) {
	t.Helper()
	f, err := os.CreateTemp(filepath.Dir(jumpHostAuthorizedKeys), ".tmp-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		t.Fatalf("Write: %v", err)
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		t.Fatalf("Chmod: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.Rename(f.Name(), jumpHostAuthorizedKeys); err != nil {
		t.Fatalf("Rename: %v", err)
	}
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
