package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hnasheralneam/chaski-relay/pkg/relay"
	"github.com/hnasheralneam/chaski-relay/proto"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "invite":
		runInvite(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("chaski-relay", version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: chaski-relay <serve|invite|version> [flags]")
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", envOr("CHASKI_RELAY_ADDR", ":8090"), "listen address")
	dataDir := fs.String("data", envOr("CHASKI_RELAY_DATA", "./relay-data"), "SQLite data directory")
	name := fs.String("name", envOr("CHASKI_RELAY_NAME", "Chaski Group"), "server display name")
	publicURL := fs.String("public-url", envOr("CHASKI_RELAY_PUBLIC_URL", ""), "public URL used in invite links")
	adminToken := fs.String("admin-token", envOr("CHASKI_RELAY_ADMIN_TOKEN", ""), "optional admin bearer token for /v1/admin/*")
	_ = fs.Parse(args)

	st, err := relay.OpenStore(*dataDir, *name)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	members, err := st.CountMembers()
	if err != nil {
		log.Fatalf("count members: %v", err)
	}
	if members == 0 {
		code, err := st.CreateInvite(10, 7*24*time.Hour)
		if err != nil {
			log.Fatalf("create initial invite: %v", err)
		}
		pub := *publicURL
		if pub == "" {
			if *addr == "" {
				pub = "http://localhost"
			} else if (*addr)[0] == ':' {
				pub = "http://localhost" + *addr
			} else {
				pub = "http://" + *addr
			}
		}
		log.Printf("first boot invite (10 uses, 7d): %s", proto.FormatInvite(pub, code))
	}

	srv := relay.NewServer(st, version, *adminToken, *publicURL)
	httpSrv := &http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
		_ = srv.Close(shCtx)
	}()

	log.Printf("chaski-relay %s (%s, fp=%s) listening on %s", version, st.Info().Name, st.Info().Fingerprint, *addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
	stop()
	<-shutdownDone
}

func runInvite(args []string) {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	dataDir := fs.String("data", envOr("CHASKI_RELAY_DATA", "./relay-data"), "SQLite data directory")
	publicURL := fs.String("public-url", envOr("CHASKI_RELAY_PUBLIC_URL", "http://localhost:8090"), "public URL for the invite link")
	uses := fs.Int("uses", 10, "max uses (0 = unlimited)")
	expires := fs.Duration("expires", 7*24*time.Hour, "expiry duration (0 = never)")
	_ = fs.Parse(args)

	st, err := relay.OpenStore(*dataDir, "")
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()
	code, err := st.CreateInvite(*uses, *expires)
	if err != nil {
		log.Fatalf("create invite: %v", err)
	}
	fmt.Println(proto.FormatInvite(*publicURL, code))
}
