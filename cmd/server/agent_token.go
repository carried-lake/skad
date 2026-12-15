package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/fabian/skad/internal/config"
	ingestpostgres "github.com/fabian/skad/internal/ingest/postgres"
	"github.com/fabian/skad/internal/supabase"
)

type agentTokenStore interface {
	IssueToken(ctx context.Context, host string) (ingestpostgres.TokenIssue, error)
	RevokeToken(ctx context.Context, id string) error
}

type agentTokenOpener func() (agentTokenStore, func(), error)

func runAgentToken(args []string) int {
	return agentTokenCommand(args, os.Stdout, os.Stderr, openAgentTokenStore)
}

func openAgentTokenStore() (agentTokenStore, func(), error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	pool, err := supabase.NewPool(cfg.DatabaseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("conectar a la base: %w", err)
	}
	return ingestpostgres.New(pool), pool.Close, nil
}

func agentTokenCommand(args []string, out, errOut io.Writer,
	open agentTokenOpener) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		agentTokenUsage(errOut)
		return 0
	}
	switch args[0] {
	case "issue":
		return agentTokenIssue(args[1:], out, errOut, open)
	case "revoke":
		return agentTokenRevoke(args[1:], out, errOut, open)
	default:
		fmt.Fprintf(errOut, "subcomando desconocido: %s\n\n", args[0])
		agentTokenUsage(errOut)
		return 2
	}
}

func agentTokenUsage(w io.Writer) {
	fmt.Fprint(w, `uso: skad-server agent-token <issue|revoke> [flags]

  issue   --host <host>   emite un token nuevo y lo imprime una sola vez
  revoke  --id <uuid>     revoca un token; repetir es idempotente
`)
}

func agentTokenIssue(args []string, out, errOut io.Writer,
	open agentTokenOpener) int {
	fs := flag.NewFlagSet("agent-token issue", flag.ContinueOnError)
	fs.SetOutput(errOut)
	host := fs.String("host", "", "host vinculado al token")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	hostValue := strings.TrimSpace(*host)
	if hostValue == "" {
		fmt.Fprintln(errOut, "error: falta --host")
		return 2
	}

	store, closeStore, err := open()
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	defer closeStore()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	issue, err := store.IssueToken(ctx, hostValue)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	fmt.Fprintf(out, "id: %s\nhost: %s\ntoken: %s\n",
		issue.ID, issue.Host, issue.Token)
	return 0
}

func agentTokenRevoke(args []string, out, errOut io.Writer,
	open agentTokenOpener) int {
	fs := flag.NewFlagSet("agent-token revoke", flag.ContinueOnError)
	fs.SetOutput(errOut)
	id := fs.String("id", "", "id del token a revocar")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	idValue := strings.TrimSpace(*id)
	if idValue == "" {
		fmt.Fprintln(errOut, "error: falta --id")
		return 2
	}

	store, closeStore, err := open()
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	defer closeStore()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := store.RevokeToken(ctx, idValue); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	fmt.Fprintf(out, "token %s revocado\n", idValue)
	return 0
}
