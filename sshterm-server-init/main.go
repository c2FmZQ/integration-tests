// sshterm-server-init writes the authorized_keys file of sshterm-server's
// built-in jump host, and then runs sshterm-server.
//
// tlsproxy creates its SSH CA key when it starts, so the authorized_keys file
// can't be static. It is rendered from a template where @CA_PUBLIC_KEY@ is
// replaced with the CA's public key, fetched from tlsproxy.
//
// Usage:
//
//	sshterm-server-init --ca-url=<url> --template=<file> --output=<file> -- <sshterm-server flags>
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const placeholder = "@CA_PUBLIC_KEY@"

func main() {
	caURL := flag.String("ca-url", "", "The URL of the SSH CA's public key.")
	template := flag.String("template", "", "The authorized_keys template.")
	output := flag.String("output", "", "The authorized_keys file to write.")
	server := flag.String("server", "/bin/sshterm-server", "The sshterm-server binary.")
	timeout := flag.Duration("timeout", 2*time.Minute, "How long to wait for the SSH CA.")
	flag.Parse()

	if *caURL == "" || *template == "" || *output == "" {
		log.Fatal("--ca-url, --template, and --output are required")
	}
	tmpl, err := os.ReadFile(*template)
	if err != nil {
		log.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Contains(tmpl, []byte(placeholder)) {
		log.Fatalf("%s doesn't contain %s", *template, placeholder)
	}
	caKey, err := fetchCAKey(*caURL, *timeout)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("SSH CA key: %s", caKey)
	ak := bytes.ReplaceAll(tmpl, []byte(placeholder), caKey)
	if err := writeFileAtomic(*output, ak); err != nil {
		log.Fatal(err)
	}

	args := append([]string{*server}, flag.Args()...)
	log.Printf("Running %q", args)
	if err := syscall.Exec(*server, args, os.Environ()); err != nil {
		log.Fatalf("Exec(%s): %v", *server, err)
	}
}

// fetchCAKey fetches the SSH CA's public key, retrying until tlsproxy is
// ready, and returns it in authorized_keys format without its comment.
func fetchCAKey(url string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(timeout)
	for {
		key, err := tryFetchCAKey(client, url)
		if err == nil {
			return key, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("SSH CA not ready after %s: %w", timeout, err)
		}
		log.Printf("Waiting for SSH CA: %v", err)
		time.Sleep(time.Second)
	}
}

func tryFetchCAKey(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(body)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	return bytes.TrimSpace(ssh.MarshalAuthorizedKey(key)), nil
}

// writeFileAtomic writes the file with a rename, because sshterm-server
// re-reads it on every jump host connection.
func writeFileAtomic(name string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}
