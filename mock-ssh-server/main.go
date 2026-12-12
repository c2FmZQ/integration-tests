package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

func main() {
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok {
				log.Printf("PublicKeyCallback: PublicKey is not a cert (%T)", key)
				return nil, fmt.Errorf("not a certificate")
			}

			// The certificates of both SSH CAs are accepted. The
			// post-quantum CA has an mldsa44-ed25519 key.
			var caKeys [][]byte
			for _, caURL := range []string{
				"https://ssh.example.com/ssh/ca",
				"https://ssh.example.com/ssh/pq-ca",
			} {
				caKey, err := fetchCAKey(caURL)
				if err != nil {
					log.Printf("PublicKeyCallback: %v", err)
					return nil, err
				}
				caKeys = append(caKeys, caKey.Marshal())
			}

			checker := ssh.CertChecker{
				IsUserAuthority: func(auth ssh.PublicKey) bool {
					return slices.ContainsFunc(caKeys, func(k []byte) bool {
						return bytes.Equal(k, auth.Marshal())
					})
				},
			}

			if err := checker.CheckCert(conn.User(), cert); err != nil {
				log.Printf("PublicKeyCallback: CheckCert: %v", err)
				return nil, err
			}
			return &ssh.Permissions{}, nil
		},
	}

	privateBytes, err := os.ReadFile("mock_ssh_server_key")
	if err != nil {
		log.Fatal("Failed to load private key: ", err)
	}

	private, err := ssh.ParsePrivateKey(privateBytes)
	if err != nil {
		log.Fatal("Failed to parse private key: ", err)
	}
	config.AddHostKey(private)

	listener, err := net.Listen("tcp", ":22")
	if err != nil {
		log.Fatalf("Failed to listen on :22: %v", err)
	}
	log.Printf("Listening on %s", listener.Addr())

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Failed to accept incoming connection: %v", err)
			continue
		}
		log.Printf("Accepted new connection from %s", conn.RemoteAddr())

		serverConn, chans, reqs, err := ssh.NewServerConn(conn, config)
		if err != nil {
			log.Printf("Failed to handshake: %v", err)
			continue
		}
		go ssh.DiscardRequests(reqs)

		for newChannel := range chans {
			if newChannel.ChannelType() != "session" {
				newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
				continue
			}
			log.Print("Started new session")
			channel, requests, err := newChannel.Accept()
			if err != nil {
				log.Printf("Could not accept channel: %v", err)
				continue
			}

			go func(in <-chan *ssh.Request) {
				for req := range in {
					switch req.Type {
					case "shell":
						req.Reply(true, nil)
					case "pty-req":
						req.Reply(true, nil)
					}
				}
			}(requests)

			go func() {
				defer channel.Close()
				channel.Write([]byte(fmt.Sprintf("Hello %s\n", serverConn.User())))
				for i := range 10 {
					channel.Write([]byte(fmt.Sprintf("%d\n", 10-i)))
					time.Sleep(1 * time.Second)
				}
				channel.Write([]byte("bye\n"))
			}()
		}
	}
}

// fetchCAKey returns the public key of the SSH CA at caURL.
func fetchCAKey(caURL string) (ssh.PublicKey, error) {
	resp, err := http.Get(caURL)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", caURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", caURL, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", caURL, err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", caURL, err)
	}
	return key, nil
}
