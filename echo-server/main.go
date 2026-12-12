// echo-server sends back everything that it receives on TCP port 7, like
// the Echo Protocol (RFC 862). It is the target of the WebSocket tests.
package main

import (
	"io"
	"log"
	"net"
)

func main() {
	ln, err := net.Listen("tcp", ":7")
	if err != nil {
		log.Fatalf("Listen: %v", err)
	}
	log.Printf("Listening on %s", ln.Addr())
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("Accept: %v", err)
			continue
		}
		go func() {
			defer conn.Close()
			n, err := io.Copy(conn, conn)
			log.Printf("%s: echoed %d bytes, err=%v", conn.RemoteAddr(), n, err)
		}()
	}
}
