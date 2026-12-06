package alert

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSyslogUDP(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()

	sender, err := NewSyslog("udp://" + conn.LocalAddr().String())
	if err != nil {
		t.Fatalf("NewSyslog: %v", err)
	}
	if sender.Name() != "syslog" {
		t.Fatalf("nombre = %q", sender.Name())
	}

	body := []byte(`{"schema":"scanner.event/v1","tipo":"alerta"}`)
	if err := sender.Send(context.Background(), Message{Body: body, Kind: TipoAlerta}); err != nil {
		t.Fatalf("Send: %v", err)
	}

	buffer := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := conn.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	assertRFC5424(t, string(buffer[:n]), "CVE_ACTUAR", string(body))
}

func TestSyslogTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	sender, err := NewSyslog("tcp://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("NewSyslog: %v", err)
	}

	done := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- ""
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		done <- line
	}()

	body := []byte(`{"schema":"scanner.event/v1","tipo":"resumen"}`)
	if err := sender.Send(context.Background(), Message{Body: body, Kind: TipoResumen}); err != nil {
		t.Fatalf("Send: %v", err)
	}

	select {
	case line := <-done:
		assertRFC5424(t, strings.TrimSuffix(line, "\n"), "RESUMEN", string(body))
	case <-time.After(2 * time.Second):
		t.Fatal("no llegó el mensaje TCP")
	}
}

func TestSyslogAddrInvalida(t *testing.T) {
	for _, raw := range []string{
		"",
		"127.0.0.1:514",
		"tls://127.0.0.1:514",
		"udp://127.0.0.1",
		"udp://:514",
		"udp://127.0.0.1:99999",
	} {
		if _, err := NewSyslog(raw); err == nil {
			t.Fatalf("NewSyslog(%q) aceptó una dirección inválida", raw)
		}
	}
}

func assertRFC5424(t *testing.T, line, msgid, body string) {
	t.Helper()
	parts := strings.SplitN(line, " ", 7)
	if len(parts) != 7 {
		t.Fatalf("mensaje incompleto: %q", line)
	}
	if parts[0] != "<14>1" {
		t.Fatalf("pri/version = %q", parts[0])
	}
	if _, err := time.Parse(time.RFC3339, parts[1]); err != nil {
		t.Fatalf("timestamp = %q: %v", parts[1], err)
	}
	if parts[3] != "scanner" || parts[4] != "-" || parts[5] != msgid {
		t.Fatalf("app/msgid = %q/%q/%q", parts[3], parts[4], parts[5])
	}
	if !strings.HasSuffix(parts[6], "- "+body) {
		t.Fatalf("cuerpo = %q", parts[6])
	}
}
