package alert

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// timeoutSyslog es el límite para abrir y escribir el mensaje.
const timeoutSyslog = 5 * time.Second

// Syslog entrega eventos como mensajes RFC 5424 por UDP o TCP.
type Syslog struct {
	Network string
	Address string
	Timeout time.Duration
}

// NewSyslog valida la dirección y arma el emisor.
func NewSyslog(raw string) (Syslog, error) {
	network, address, err := ParseSyslogAddr(raw)
	if err != nil {
		return Syslog{}, err
	}
	return Syslog{Network: network, Address: address, Timeout: timeoutSyslog}, nil
}

// ParseSyslogAddr exige udp://host:puerto o tcp://host:puerto.
func ParseSyslogAddr(raw string) (string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", fmt.Errorf("syslog: dirección inválida (%q): %w", raw, err)
	}
	network := parsed.Scheme
	if network != "udp" && network != "tcp" {
		return "", "", fmt.Errorf("syslog: usa udp:// o tcp:// en la dirección, recibido %q", raw)
	}
	host, port, err := net.SplitHostPort(parsed.Host)
	if err != nil || host == "" {
		return "", "", fmt.Errorf("syslog: la dirección necesita host y puerto (%q)", raw)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", "", fmt.Errorf("syslog: puerto inválido (%q)", port)
	}
	return network, parsed.Host, nil
}

// Name identifica el canal en la outbox.
func (s Syslog) Name() string {
	return "syslog"
}

// Send escribe un mensaje RFC 5424 con el JSON del evento.
func (s Syslog) Send(ctx context.Context, msg Message) error {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = timeoutSyslog
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, s.Network, s.Address)
	if err != nil {
		return fmt.Errorf("syslog: conectar %s://%s: %w", s.Network, s.Address, err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		conn.SetWriteDeadline(deadline)
	} else {
		conn.SetWriteDeadline(time.Now().Add(timeout))
	}

	line := formatRFC5424(time.Now(), msg)
	if s.Network == "tcp" {
		line += "\n"
	}
	if _, err := conn.Write([]byte(line)); err != nil {
		return fmt.Errorf("syslog: escribir: %w", err)
	}
	return nil
}

func formatRFC5424(at time.Time, msg Message) string {
	msgid := "CVE_ACTUAR"
	if msg.Kind == TipoResumen {
		msgid = "RESUMEN"
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "-"
	}
	host = strings.ReplaceAll(host, " ", "_")
	// <14> = facility user (1) * 8 + severidad informativa (6).
	return fmt.Sprintf("<14>1 %s %s scanner - %s - %s",
		at.UTC().Format(time.RFC3339), host, msgid, msg.Body)
}
