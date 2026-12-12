package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"golang.org/x/crypto/ssh"
)

// The tests in this file run tlsproxy's CLI tools, ssh-cert and wssclient,
// as a user would. Both get access tokens from tlsproxy's local OIDC server
// on ssh.example.com with OAuth 2.0 Device Authorization, which the tests
// approve in the browser.

const (
	sshBaseURL      = "https://ssh.example.com"
	sshCertEndpoint = "https://ssh.example.com/ssh/cert"
	// The certificate endpoint of the post-quantum SSH CA.
	sshPQCertEndpoint = "https://ssh.example.com/ssh/pq-cert"
	jumpHostURL       = "wss://ssh.example.com/_ws/sshterm-server"
	mockSSHServer     = "mock-ssh-server.example.com:22"
)

// TestSSHCert gets certificates from each SSH CA with ssh-cert, for keys of
// several types in a single request, and checks them. A second run doesn't
// need the browser, since the certificates are still valid.
func TestSSHCert(t *testing.T) {
	for _, ca := range []struct {
		name     string
		endpoint string
		caURL    string
	}{
		{"ECDSA CA", sshCertEndpoint, sshCAURL},
		{"mldsa44-ed25519 CA", sshPQCertEndpoint, sshPQCAURL},
	} {
		t.Run(ca.name, func(t *testing.T) {
			dir := t.TempDir()
			// Both CAs sign classic and post-quantum keys: the
			// composite mldsa44-ed25519, and pure ML-DSA, whose
			// certificate types only golang.org/x/crypto/ssh
			// supports.
			keys := []ssh.Signer{
				newEd25519Signer(t),
				newECDSASigner(t),
				newCompositeSigner(t),
				newMLDSA65Signer(t),
			}
			certs := sshCertTool(t, dir, "bob@example.com", ca.endpoint, keys...)

			caKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sshCAKey(t, ca.caURL)))
			if err != nil {
				t.Fatalf("ParseAuthorizedKey: %v", err)
			}
			now := uint64(time.Now().Unix())
			for i, cert := range certs {
				keyType := keys[i].PublicKey().Type()
				if got, want := cert.Key.Marshal(), keys[i].PublicKey().Marshal(); !bytes.Equal(got, want) {
					t.Errorf("Certificate %d is for key %s, want %s", i, cert.Key.Type(), keyType)
				}
				if !bytes.Equal(cert.SignatureKey.Marshal(), caKey.Marshal()) {
					t.Errorf("Certificate %d (%s) isn't signed by the SSH CA", i, keyType)
				}
				if cert.CertType != ssh.UserCert {
					t.Errorf("Certificate %d (%s) type = %d, want user certificate", i, keyType, cert.CertType)
				}
				// bob@example.com is a member of ssh-users.
				for _, p := range []string{"bob@example.com", "group:ssh-users"} {
					if !slices.Contains(cert.ValidPrincipals, p) {
						t.Errorf("Certificate %d (%s) principals = %v, want %s", i, keyType, cert.ValidPrincipals, p)
					}
				}
				if now < cert.ValidAfter || now >= cert.ValidBefore {
					t.Errorf("Certificate %d (%s) isn't valid now: [%d, %d)", i, keyType, cert.ValidAfter, cert.ValidBefore)
				}
				t.Logf("Certificate %d: %s key, signed with %s", i, keyType, cert.Signature.Format)
			}

			// The certificates are current: no device authorization.
			run := startTool(t, []string{"HOME=" + dir}, nil, nil, "ssh-cert", "-config="+filepath.Join(dir, "ssh-cert.json"))
			if err := run.wait(t, 30*time.Second); err != nil {
				t.Fatalf("ssh-cert: %v\n%s", err, run.output())
			}
			if out := run.output(); strings.Count(out, "is current") != len(keys) {
				t.Errorf("Second ssh-cert run output:\n%s\nwant %d current certificates", out, len(keys))
			}
		})
	}
}

// TestWSSClient connects to mock-ssh-server with SSH, through
// sshterm-server's built-in jump host, with wssclient as the transport of
// the first SSH connection, like an SSH ProxyCommand. ssh-cert gets the
// certificate that authenticates the user with both SSH servers. Each
// subtest uses another set of HTTP protocols for the WebSocket connection.
func TestWSSClient(t *testing.T) {
	dir := t.TempDir()
	signer := newEd25519Signer(t)
	cert := sshCertTool(t, dir, "bob@example.com", sshCertEndpoint, signer)[0]
	certSigner, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}
	setJumpHostRules(t, `principals="group:ssh-users",permitopen="`+mockSSHServer+`"`)

	// Without -protocols, wssclient uses h2 or http/1.1. HTTP/2 needs a
	// binary built with -tags http2legacy on Go 1.27.
	h2OK := slices.Contains(strings.Split(os.Getenv("TLSPROXY_BUILD_TAGS"), ","), "http2legacy")
	t.Logf("TLSPROXY_BUILD_TAGS=%q", os.Getenv("TLSPROXY_BUILD_TAGS"))

	// With -cache-token, only the first connection needs the browser.
	env := []string{"HOME=" + dir, "XDG_CACHE_HOME=" + filepath.Join(dir, "cache")}
	first := true
	for _, tc := range []struct {
		name      string
		protocols string
		wantErr   string
	}{
		{name: "default"},
		{name: "http/1.1", protocols: "http/1.1"},
		{name: "h2", protocols: "h2"},
		{name: "h3", protocols: "h3"},
		{name: "all", protocols: "h3,h2,http/1.1"},
	} {
		if tc.protocols == "h2" && !h2OK {
			tc.wantErr = "http2legacy"
		}
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"-client-id=wssclient", "-scopes=sshterm-wss", "-cache-token"}
			if tc.protocols != "" {
				args = append(args, "-protocols="+tc.protocols)
			}
			approver := ""
			if first {
				approver = "bob@example.com"
			}
			conn, run := wssclientConn(t, env, approver, args...)
			defer conn.Close()

			if tc.wantErr != "" {
				err := run.wait(t, 30*time.Second)
				if err == nil || !strings.Contains(run.output(), tc.wantErr) {
					t.Fatalf("wssclient: %v\n%s\nwant an error with %q", err, run.output(), tc.wantErr)
				}
				return
			}
			first = false
			greeting := sshThroughJumpHost(t, conn, certSigner)
			if want := "Hello bob@example.com"; greeting != want {
				t.Errorf("mock-ssh-server said %q, want %q", greeting, want)
			}
			conn.Close()
			// Like OpenSSH with its ProxyCommand. The WebSocket
			// connection stays open until wssclient exits, since it
			// can't be half-closed.
			if err := run.stop(t); err != nil {
				t.Errorf("wssclient: %v\n%s", err, run.output())
			}
		})
	}
}

// TestWSSClientPostQuantum connects to mock-ssh-server through the jump
// host, like TestWSSClient, with post-quantum user keys and certificates
// from the post-quantum SSH CA: a composite mldsa44-ed25519 key, and a pure
// ML-DSA-65 key with a Go-specific certificate type. Both SSH servers use
// golang.org/x/crypto/ssh.
func TestWSSClientPostQuantum(t *testing.T) {
	dir := t.TempDir()
	keys := []ssh.Signer{newCompositeSigner(t), newMLDSA65Signer(t)}
	certs := sshCertTool(t, dir, "bob@example.com", sshPQCertEndpoint, keys...)
	setJumpHostRules(t, `principals="group:ssh-users",permitopen="`+mockSSHServer+`"`)

	env := []string{"HOME=" + dir, "XDG_CACHE_HOME=" + filepath.Join(dir, "cache")}
	for i, key := range keys {
		t.Run(key.PublicKey().Type(), func(t *testing.T) {
			certSigner, err := ssh.NewCertSigner(certs[i], key)
			if err != nil {
				t.Fatalf("NewCertSigner: %v", err)
			}
			approver := ""
			if i == 0 {
				approver = "bob@example.com"
			}
			// HTTP/3 works with or without -tags http2legacy.
			conn, run := wssclientConn(t, env, approver, "-client-id=wssclient", "-scopes=sshterm-wss", "-cache-token", "-protocols=h3")
			defer conn.Close()
			greeting := sshThroughJumpHost(t, conn, certSigner)
			if want := "Hello bob@example.com"; greeting != want {
				t.Errorf("mock-ssh-server said %q, want %q", greeting, want)
			}
			conn.Close()
			if err := run.stop(t); err != nil {
				t.Errorf("wssclient: %v\n%s", err, run.output())
			}
		})
	}

	// ssh.example.com's local OIDC server has accessTokenAlgorithm:
	// EdDSA. Check the access token that wssclient cached.
	tokens, err := filepath.Glob(filepath.Join(dir, "cache", "wssclient", "*.token"))
	if err != nil || len(tokens) != 1 {
		t.Fatalf("Cached tokens: %v, %v, want one", tokens, err)
	}
	b, err := os.ReadFile(tokens[0])
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	token := strings.TrimSpace(string(b))
	issuer, jwksURI := oidcDiscovery(t, sshBaseURL)
	if hdr := verifyJWT(t, token, jwksURI); hdr.Alg != "EdDSA" {
		t.Errorf("Access token algorithm = %q, want EdDSA", hdr.Alg)
	}
	if got := jwtIssuer(t, token); got != issuer {
		t.Errorf("Access token issuer = %q, want %q", got, issuer)
	}
}

// TestWSSClientScopes checks that the WebSocket endpoints of
// ssh.example.com reject connections without an access token, and access
// tokens without the sshterm-wss scope.
func TestWSSClientScopes(t *testing.T) {
	dir := t.TempDir()
	env := []string{"HOME=" + dir}

	t.Run("no token", func(t *testing.T) {
		conn, run := wssclientConn(t, env, "")
		defer conn.Close()
		if err := run.wait(t, 30*time.Second); err == nil || !strings.Contains(run.output(), "the endpoint may require authentication") {
			t.Fatalf("wssclient: %v\n%s\nwant an authentication error", err, run.output())
		}
	})

	t.Run("ssh scope", func(t *testing.T) {
		// The ssh scope is for the SSH CA only. wssclient warns about it.
		conn, run := wssclientConn(t, env, "bob@example.com", "-client-id=wssclient", "-scopes=ssh")
		defer conn.Close()
		if err := run.wait(t, 30*time.Second); err == nil || !strings.Contains(run.output(), "check that -scopes includes one of the endpoint's scopes") {
			t.Fatalf("wssclient: %v\n%s\nwant a scope error", err, run.output())
		}
		if !strings.Contains(run.output(), `Warning: -scopes includes "ssh"`) {
			t.Errorf("wssclient output:\n%s\nwant a warning about the ssh scope", run.output())
		}
	})
}

// sshCertTool gets certificates for keys from the SSH CA at certEndpoint
// with ssh-cert, approved in the browser by id. It writes the public keys, the certificates and
// ssh-cert's configuration in dir.
func sshCertTool(t *testing.T, dir, id, certEndpoint string, keys ...ssh.Signer) []*ssh.Certificate {
	t.Helper()
	config := filepath.Join(dir, "ssh-cert.json")
	env := []string{"HOME=" + dir}
	var pubFiles []string
	for i, key := range keys {
		f := filepath.Join(dir, fmt.Sprintf("id_%d.pub", i))
		if err := os.WriteFile(f, ssh.MarshalAuthorizedKey(key.PublicKey()), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		pubFiles = append(pubFiles, f)
	}

	run := startTool(t, env, nil, nil, "ssh-cert", append([]string{
		"config",
		"-config=" + config,
		"-base-url=" + sshBaseURL,
		"-cert-endpoint=" + certEndpoint,
		"-client-id=ssh-cert",
		"-qr=false",
		"-browser=none",
		"-insecuredns",
	}, pubFiles...)...)
	if err := run.wait(t, 30*time.Second); err != nil {
		t.Fatalf("ssh-cert config: %v\n%s", err, run.output())
	}

	run = startTool(t, env, nil, nil, "ssh-cert", "-config="+config)
	approveDevice(t, run, id, "ssh-cert", "ssh")
	if err := run.wait(t, 30*time.Second); err != nil {
		t.Fatalf("ssh-cert: %v\n%s", err, run.output())
	}
	t.Logf("ssh-cert output:\n%s", run.output())

	var certs []*ssh.Certificate
	for _, f := range pubFiles {
		certFile := strings.TrimSuffix(f, ".pub") + "-cert.pub"
		b, err := os.ReadFile(certFile)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			t.Fatalf("ParseAuthorizedKey(%s): %v", certFile, err)
		}
		cert, ok := key.(*ssh.Certificate)
		if !ok {
			t.Fatalf("%s isn't a certificate: %T", certFile, key)
		}
		certs = append(certs, cert)
	}
	return certs
}

// wssclientConn runs wssclient to the jump host's WebSocket endpoint, and
// returns a connection to its stdin and stdout. When approver isn't empty,
// it approves wssclient's device authorization in the browser.
func wssclientConn(t *testing.T, env []string, approver string, args ...string) (net.Conn, *toolRun) {
	t.Helper()
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe: %v", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe: %v", err)
	}
	args = append([]string{"-qr=false", "-browser=none", "-insecuredns"}, args...)
	run := startTool(t, env, stdinR, stdoutW, "wssclient", append(args, jumpHostURL)...)
	// The child has its own copies.
	stdinR.Close()
	stdoutW.Close()
	conn := &pipeConn{r: stdoutR, w: stdinW}
	t.Cleanup(func() {
		conn.Close()
		stdoutR.Close()
	})
	if approver != "" {
		// The verification page shows the requested scopes.
		var scopes string
		for _, arg := range args {
			if v, ok := strings.CutPrefix(arg, "-scopes="); ok {
				scopes = v
			}
		}
		approveDevice(t, run, approver, "wssclient", scopes)
	}
	return conn, run
}

// sshThroughJumpHost connects to the jump host over conn, then to
// mock-ssh-server through the jump host, and returns the first line that
// mock-ssh-server sends.
func sshThroughJumpHost(t *testing.T, conn net.Conn, signer ssh.Signer) string {
	t.Helper()
	config := &ssh.ClientConfig{
		User: "bob@example.com",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		// The jump host and mock-ssh-server generate their host keys
		// when they start. The tests only check that the connections
		// work.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         30 * time.Second,
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, "ssh.example.com-wss", config)
	if err != nil {
		t.Fatalf("SSH to the jump host: %v", err)
	}
	jump := ssh.NewClient(c, chans, reqs)
	defer jump.Close()

	targetConn, err := jump.Dial("tcp", mockSSHServer)
	if err != nil {
		t.Fatalf("Dial(%s) through the jump host: %v", mockSSHServer, err)
	}
	c, chans, reqs, err = ssh.NewClientConn(targetConn, mockSSHServer, config)
	if err != nil {
		t.Fatalf("SSH to %s: %v", mockSSHServer, err)
	}
	target := ssh.NewClient(c, chans, reqs)
	defer target.Close()

	session, err := target.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer session.Close()
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := session.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("Read from %s: %v", mockSSHServer, err)
	}
	return strings.TrimSpace(line)
}

// approveDevice waits for run to show the verification URL of its device
// authorization request, and approves the request in the browser as id. It
// checks that the page shows the expected client ID and scopes.
func approveDevice(t *testing.T, run *toolRun, id, clientID, scopes string) {
	t.Helper()
	var verifyURL string
	select {
	case verifyURL = <-run.urls:
	case err := <-run.exited:
		run.exited <- err
		t.Fatalf("%s exited before device authorization: %v\n%s", run.name, err, run.output())
	case <-time.After(30 * time.Second):
		t.Fatalf("%s didn't show a verification URL:\n%s", run.name, run.output())
	}
	t.Logf("Verification URL: %s", verifyURL)

	ctx, cancel := chromedp.NewRemoteAllocator(t.Context(), chromeWS)
	defer cancel()
	ctx, cancel = chromedp.NewContext(ctx, chromedp.WithLogf(t.Logf))
	defer cancel()
	if err := chromedp.Run(ctx); err != nil {
		t.Fatalf("chromedp.Run: %v", err)
	}
	ctx, cancel = chromedp.NewContext(ctx, chromedp.WithNewBrowserContext())
	defer cancel()
	ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	if err := navigateWithSSO(t, ctx, id, verifyURL); err != nil {
		t.Fatalf("navigate(%s): %v", verifyURL, err)
	}
	var message string
	if err := chromedp.Run(ctx,
		chromedp.WaitVisible(`a[tkey=oidc-approve-button]`),
		chromedp.Text(`#message`, &message),
	); err != nil {
		dumpPageContent(t, ctx)
		t.Fatalf("Verification page: %v", err)
	}
	for _, want := range []string{clientID, "(" + scopes + ")"} {
		if !strings.Contains(message, want) {
			t.Errorf("Verification page:\n%s\nwant %q", message, want)
		}
	}
	if err := chromedp.Run(ctx, chromedp.Click(`a[tkey=oidc-approve-button]`)); err != nil {
		t.Fatalf("Click Approve: %v", err)
	}
	// The page shows the result, then tries to close itself.
	for {
		err := chromedp.Run(ctx, chromedp.Text(`#message`, &message))
		if err != nil && ctx.Err() != nil {
			t.Fatalf("Approval didn't complete: %v (last message %q)", err, message)
		}
		if err != nil || strings.Contains(message, "Approved") {
			return
		}
		if !strings.Contains(message, "Device Authorization Request") {
			t.Fatalf("Approval failed: %q", message)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// verifyURLRE matches the verification URL of the local OIDC server.
var verifyURLRE = regexp.MustCompile(`https://\S+/device/verification\S*`)

// toolRun is a CLI tool that runs in the background.
type toolRun struct {
	name string
	cmd  *exec.Cmd
	// urls receives the verification URL, when the tool shows one.
	urls chan string
	// exited receives the result of the tool when it exits.
	exited chan error

	mu  sync.Mutex
	out strings.Builder
}

// startTool starts /bin/<name> with args, and env as the environment. The
// tool's stderr, and its stdout unless stdout is set, are available from
// output. The tool is killed when the test ends, if it is still running.
func startTool(t *testing.T, env []string, stdin io.Reader, stdout io.Writer, name string, args ...string) *toolRun {
	t.Helper()
	cmd := exec.Command("/bin/"+name, args...)
	run := &toolRun{
		name:   name,
		cmd:    cmd,
		urls:   make(chan string, 1),
		exited: make(chan error, 1),
	}
	pr, pw := io.Pipe()
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.Stderr = pw
	cmd.Stdout = pw
	if stdout != nil {
		cmd.Stdout = stdout
	}
	t.Logf("Running %s %s", name, strings.Join(args, " "))
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start(%s): %v", name, err)
	}

	scanned := make(chan struct{})
	go func() {
		defer close(scanned)
		s := bufio.NewScanner(pr)
		for s.Scan() {
			line := s.Text()
			run.mu.Lock()
			run.out.WriteString(line + "\n")
			run.mu.Unlock()
			if u := verifyURLRE.FindString(line); u != "" {
				select {
				case run.urls <- u:
				default:
				}
			}
		}
	}()
	go func() {
		err := cmd.Wait()
		pw.Close()
		<-scanned
		run.exited <- err
	}()
	t.Cleanup(func() {
		select {
		case err := <-run.exited:
			run.exited <- err
		default:
			cmd.Process.Kill()
		}
	})
	return run
}

// wait waits for the tool to exit, and returns its result.
func (r *toolRun) wait(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case err := <-r.exited:
		r.exited <- err
		return err
	case <-time.After(timeout):
		t.Fatalf("%s didn't exit after %s:\n%s", r.name, timeout, r.output())
		return nil
	}
}

// stop sends SIGHUP to the tool, and returns its result.
func (r *toolRun) stop(t *testing.T) error {
	t.Helper()
	if err := r.cmd.Process.Signal(syscall.SIGHUP); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("Signal: %v", err)
	}
	return r.wait(t, 30*time.Second)
}

// output returns the tool's output so far.
func (r *toolRun) output() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out.String()
}

// pipeConn is a net.Conn that reads from r and writes to w. Close only
// closes w, like the end of the input of an SSH ProxyCommand: closing r
// while the tool still writes to it would kill the tool with SIGPIPE. r is
// closed when the test ends.
type pipeConn struct {
	r, w *os.File
}

func (c *pipeConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error) { return c.w.Write(b) }

func (c *pipeConn) Close() error {
	c.w.Close()
	return nil
}

func (c *pipeConn) LocalAddr() net.Addr  { return pipeAddr{} }
func (c *pipeConn) RemoteAddr() net.Addr { return pipeAddr{} }
func (c *pipeConn) SetDeadline(t time.Time) error {
	return errors.Join(c.r.SetDeadline(t), c.w.SetDeadline(t))
}
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.r.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.w.SetWriteDeadline(t) }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "wssclient" }

func newEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}

func newECDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}

// newCompositeSigner returns a signer with a composite ML-DSA-44 and Ed25519
// key, ssh-mldsa44-ed25519.
func newCompositeSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateCompositeKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}

// newMLDSA65Signer returns a signer with a pure ML-DSA-65 key,
// ssh-mldsa-65.
func newMLDSA65Signer(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}
