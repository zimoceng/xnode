//go:build unix

package main

import (
	"net"
	"os"
	"strings"
)

// sdNotify sends a pure-Go systemd sd_notify(3) datagram to $NOTIFY_SOCKET with zero external
// dependencies, supporting both filesystem Unix sockets and Linux @abstract sockets (#6).
func sdNotify(state string) error {
	sock := strings.TrimSpace(os.Getenv("NOTIFY_SOCKET"))
	if sock == "" || state == "" {
		return nil
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
