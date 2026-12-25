// Command relay copies each connection to one listener to an address,
// both ways, passing on each side's end of writing, and ends by itself
// after <life>, a duration: relay <life> <listen-network>
// <listen-address> <dial-network> <dial-address> [<client-ip>]. With a
// client's address it closes every other client's connections, since
// Docker's socket is root on its host. The end-to-end suite runs it to
// give its server the local Docker's socket over the network, as the
// server's provider mounts none.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

func main() {
	if len(os.Args) != 6 && len(os.Args) != 7 {
		fmt.Fprintln(os.Stderr, "usage: relay <life> <listen-network> <listen-address> <dial-network> <dial-address> [<client-ip>]")
		os.Exit(2)
	}
	life, err := time.ParseDuration(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	time.AfterFunc(life, func() { os.Exit(0) })
	ln, err := net.Listen(os.Args[2], os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if len(os.Args) == 7 {
			if host, _, err := net.SplitHostPort(c.RemoteAddr().String()); err != nil || !net.ParseIP(host).Equal(net.ParseIP(os.Args[6])) {
				_ = c.Close()
				continue
			}
		}
		go relay(c, os.Args[4], os.Args[5])
	}
}

// closeWriter is a connection whose writing ends on its own.
type closeWriter interface{ CloseWrite() error }

func relay(c net.Conn, network, address string) {
	defer func() { _ = c.Close() }()
	d, err := net.Dial(network, address)
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	var wg sync.WaitGroup
	pipe := func(to, from net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(to, from)
		if cw, ok := to.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}
	wg.Add(2)
	go pipe(d, c)
	go pipe(c, d)
	wg.Wait()
}
