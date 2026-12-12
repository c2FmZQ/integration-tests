package integration_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/chromedp"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// TestPKIGetCertificateP12 gets a client certificate and its key in a
// PKCS#12 file from tlsproxy's PKI page, and uses them to connect to
// secure.example.com, which requires a client certificate from one of the
// two CAs. The key is generated in the browser.
func TestPKIGetCertificateP12(t *testing.T) {
	for _, tc := range []struct {
		name string
		// endpoint is the CA's certificate management page.
		endpoint string
		keyType  string
		wantKey  x509.PublicKeyAlgorithm
		wantSig  x509.SignatureAlgorithm
	}{
		{
			name:     "ECDSA",
			endpoint: "https://pki.example.com/manage",
			keyType:  "ecdsa-p256",
			wantKey:  x509.ECDSA,
			wantSig:  x509.ECDSAWithSHA256,
		},
		{
			// A post-quantum key, from a CA with an ECDSA key.
			name:     "ML-DSA-44 key, ECDSA CA",
			endpoint: "https://pki.example.com/manage",
			keyType:  "mldsa-44",
			wantKey:  x509.MLDSA,
			wantSig:  x509.ECDSAWithSHA256,
		},
		{
			// Post-quantum key and CA.
			name:     "ML-DSA-65 key, ML-DSA-65 CA",
			endpoint: "https://pki.example.com/pq",
			keyType:  "mldsa-65",
			wantKey:  x509.MLDSA,
			wantSig:  x509.MLDSA65,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, cert := pkiGetCertificateP12(t, tc.endpoint, tc.keyType)
			t.Logf("Received a %T and a X.509 Certificate with Subject: %s", key, cert.Subject)
			if cert.PublicKeyAlgorithm != tc.wantKey {
				t.Errorf("Certificate key algorithm = %s, want %s", cert.PublicKeyAlgorithm, tc.wantKey)
			}
			if cert.SignatureAlgorithm != tc.wantSig {
				t.Errorf("Certificate signature algorithm = %s, want %s", cert.SignatureAlgorithm, tc.wantSig)
			}
			checkIssuer(t, cert)

			// Verify that the certificate works.
			client := &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						Certificates: []tls.Certificate{{
							PrivateKey:  key,
							Certificate: [][]byte{cert.Raw},
							Leaf:        cert,
						}},
					},
				},
			}
			url := "https://secure.example.com/"
			resp, err := client.Get(url)
			if err != nil {
				t.Fatalf("Get(%q): %v", url, err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if got, want := resp.StatusCode, 200; got != want {
				t.Errorf("Get(%q) StatusCode: %d, want %d", url, got, want)
			}
			t.Logf("Get(%q) Body: %q", url, body)
		})
	}
}

// checkIssuer checks that cert is signed by the CA certificate at its
// issuing certificate URL.
func checkIssuer(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	if len(cert.IssuingCertificateURL) == 0 {
		t.Fatal("Certificate has no issuing certificate URL")
	}
	url := cert.IssuingCertificateURL[0]
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("Get(%q): %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Get(%q): %s, %v", url, resp.Status, err)
	}
	if block, _ := pem.Decode(b); block != nil {
		b = block.Bytes
	}
	ca, err := x509.ParseCertificate(b)
	if err != nil {
		t.Fatalf("CA certificate from %s: %v", url, err)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		t.Errorf("Certificate isn't signed by %s (%s): %v", ca.Subject, url, err)
	}
	t.Logf("Issuer: %s, %s key", ca.Subject, ca.PublicKeyAlgorithm)
}

// pkiGetCertificateP12 creates a client certificate on the CA's management
// page, as alice@example.com, with a key of type keyType, and returns them.
func pkiGetCertificateP12(t *testing.T, endpoint, keyType string) (any, *x509.Certificate) {
	t.Helper()
	ctx, cancel := chromedp.NewRemoteAllocator(t.Context(), chromeWS)
	defer cancel()

	ctx, cancel = chromedp.NewContext(ctx, chromedp.WithLogf(t.Logf))
	defer cancel()

	// create a timeout
	ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	clearCookies(t, ctx)

	// Downloads get unique names, so that the files of different
	// subtests don't replace each other.
	if err := chromedp.Run(ctx,
		browser.
			SetDownloadBehavior(browser.SetDownloadBehaviorBehaviorAllowAndName).
			WithDownloadPath("/download").
			WithEventsEnabled(true),
	); err != nil {
		t.Fatalf("browser.SetDownloadBehavior: %v", err)
	}

	done := make(chan string, 1)
	chromedp.ListenTarget(ctx, func(v interface{}) {
		if ev, ok := v.(*browser.EventDownloadProgress); ok {
			completed := "(unknown)"
			if ev.TotalBytes != 0 {
				completed = fmt.Sprintf("%0.2f%%", ev.ReceivedBytes/ev.TotalBytes*100.0)
			}
			t.Logf("Download state: %s, completed: %s", ev.State.String(), completed)
			if ev.State == browser.DownloadProgressStateCompleted {
				select {
				case done <- ev.FilePath:
				default:
				}
			}
		}
	})

	if err := navigateWithSSO(t, ctx, "alice@example.com", endpoint); err != nil {
		dumpPageContent(t, ctx)
		t.Fatalf("navigate(%s): %v", endpoint, err)
	}

	// Test PKI UI
	if err := chromedp.Run(ctx,
		chromedp.WaitVisible(`a[tkey="pki-new-cert"]`, chromedp.ByQuery),
		chromedp.Click(`a[tkey="pki-new-cert"]`, chromedp.ByQuery),

		chromedp.WaitVisible(`select[name=format]`, chromedp.ByQuery),
		chromedp.SetValue(`select[name=format]`, "p12", chromedp.ByQuery),
		chromedp.SetValue(`select[name=keytype]`, keyType, chromedp.ByQuery),
		chromedp.SetValue(`input[name=label]`, "test", chromedp.ByQuery),
		chromedp.SetValue(`select[name=usage]`, "client", chromedp.ByQuery),
		chromedp.SetValue(`input[name=pw1]`, "password", chromedp.ByQuery),
		chromedp.SetValue(`input[name=pw2]`, "password", chromedp.ByQuery),
		chromedp.Click(`button[tkey="pki-get-key-and-cert"]`, chromedp.ByQuery),
	); err != nil {
		dumpPageContent(t, ctx)
		t.Fatalf("Get key+cert: %v", err)
	}
	t.Log("Waiting for download")
	var filename string
	select {
	case filename = <-done:
	case <-ctx.Done():
		dumpPageContent(t, ctx)
		t.Fatalf("Download: %v", ctx.Err())
	}
	t.Logf("Downloaded %s", filename)
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", filename, err)
	}
	key, cert, err := pkcs12.Decode(data, "password")
	if err != nil {
		t.Fatalf("pkcs12.Decode: %v", err)
	}
	return key, cert
}
