package integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/c2FmZQ/websocket"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/quic-go/quic-go/http3"
)

// TestWebSocket sends data through WebSocket connections to echo-server,
// with HTTP/1.1, HTTP/2 (RFC 8441), and HTTP/3 (RFC 9220), and checks that
// the same data comes back. ssh.example.com requires SSO, so the connections
// use bob@example.com's session cookie, and fail without it.
//
// The connections go to:
//   - tlsproxy's own WebSocket endpoint, which forwards the data to
//     echo-server over TCP.
//   - sshterm-server's WebSocket endpoint, through tlsproxy, which forwards
//     the WebSocket connection to sshterm-server over HTTP/2.
func TestWebSocket(t *testing.T) {
	cookie := ssoCookie(t, "bob@example.com", "https://ssh.example.com")

	for _, ep := range []struct {
		name string
		url  string
	}{
		{"tlsproxy", "wss://ssh.example.com/echo"},
		{"sshterm-server", "wss://ssh.example.com/_ws/echo"},
	} {
		for _, proto := range []string{"http/1.1", "h2", "h3"} {
			t.Run(ep.name+"/"+proto, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()

				if conn, status, err := dialWebSocket(t, ctx, proto, ep.url, nil); err == nil {
					conn.Close()
					t.Fatalf("Connected without SSO cookie")
				} else if status != http.StatusForbidden {
					t.Errorf("Status without SSO cookie = %d, want %d (%v)", status, http.StatusForbidden, err)
				}

				header := http.Header{}
				header.Set("Cookie", cookie.String())
				conn, _, err := dialWebSocket(t, ctx, proto, ep.url, header)
				if err != nil {
					t.Fatalf("dialWebSocket: %v", err)
				}
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()

				echoData(t, conn, 1<<20, 32<<10)
			})
		}
	}
}

// echoData sends size bytes of random data in messages of up to chunk bytes,
// and checks that the same bytes come back. It reads and writes at the same
// time, so that flow control can't block the connection.
func echoData(t *testing.T, conn *websocket.Conn, size, chunk int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)

	errc := make(chan error, 1)
	go func() {
		for off := 0; off < len(data); off += chunk {
			if err := conn.WriteMessage(websocket.BinaryMessage, data[off:min(off+chunk, len(data))]); err != nil {
				errc <- fmt.Errorf("WriteMessage: %w", err)
				return
			}
		}
		errc <- nil
	}()

	got := make([]byte, 0, size)
	for len(got) < size {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage after %d bytes: %v", len(got), err)
		}
		got = append(got, msg...)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("Received data doesn't match sent data (%d bytes)", size)
	}
	t.Logf("Echoed %d bytes", size)
}

// ssoCookie logs in to baseURL as id with the browser, and returns
// tlsproxy's session cookie.
func ssoCookie(t *testing.T, id, baseURL string) *http.Cookie {
	t.Helper()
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

	// /.sso/ doesn't require a login. Log in with a small page that does,
	// and then check that the session is id's.
	if err := navigateWithSSO(t, ctx, id, baseURL+"/config.json"); err != nil {
		t.Fatalf("navigate(%s): %v", baseURL, err)
	}
	navigateContains(t, ctx, "", baseURL+"/.sso/", id)

	var cookies []*network.Cookie
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		var err error
		cookies, err = network.GetCookies().WithURLs([]string{baseURL}).Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("GetCookies: %v", err)
	}
	for _, c := range cookies {
		if c.Name == "TLSPROXYAUTH" {
			return &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	t.Fatalf("No TLSPROXYAUTH cookie for %s", baseURL)
	return nil
}

// dialWebSocket opens a WebSocket connection with the HTTP protocol proto:
// http/1.1, h2, or h3. It doesn't fall back to another protocol. When the
// server rejects the connection, it returns the HTTP status.
func dialWebSocket(t *testing.T, ctx context.Context, proto, url string, header http.Header) (*websocket.Conn, int, error) {
	d := &websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	var wantProtoMajor int
	switch proto {
	case "http/1.1":
		wantProtoMajor = 1
	case "h2":
		// Without SetHTTP1, the dialer requires HTTP/2.
		var p http.Protocols
		p.SetHTTP2(true)
		d.Protocols = &p
		wantProtoMajor = 2
	case "h3":
		// With no protocol in Protocols, the dialer requires HTTP/3.
		tr := &http3.Transport{}
		t.Cleanup(func() { tr.Close() })
		d.HTTP3Transport = tr
		d.Protocols = &http.Protocols{}
		wantProtoMajor = 3
	default:
		t.Fatalf("Unknown protocol %q", proto)
	}
	conn, resp, err := d.DialContext(ctx, url, header)
	var status int
	if resp != nil {
		status = resp.StatusCode
	}
	if err != nil {
		return nil, status, err
	}
	if resp.ProtoMajor != wantProtoMajor {
		conn.Close()
		return nil, status, fmt.Errorf("connected with %s, want %s", resp.Proto, proto)
	}
	return conn, status, nil
}
