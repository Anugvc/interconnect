// Command interconnectd is the Interconnect PC daemon (Linux + Windows).
//
// Phase 0 scaffolding: this builds and runs as a headless stub with clean
// signal handling so we can measure the idle CPU/RAM baseline. The subsystems
// (auth, discovery, transport, clipboard, files, inputkvm, tray) are wired up
// in later phases — see docs/phasing.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/caplagroup/interconnect/internal/api"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("interconnectd %s (%s/%s, %s)\n",
			api.Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return
	}

	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("interconnectd: ")
	log.Printf("starting %s on %s/%s", api.Version, runtime.GOOS, runtime.GOARCH)
	log.Printf("service=%s — LAN-only; no subsystems active yet (Phase 0 stub)", api.ServiceType)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Phase 1+: start auth, discovery, transport, clipboard, files, tray here.

	<-ctx.Done()
	log.Printf("shutdown signal received, stopping cleanly")
}
