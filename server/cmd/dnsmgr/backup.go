package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"

	"github.com/dns-manager/dnsmgr/server/internal/backup"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

type backupOptions struct {
	path                 string
	restore, frozen, dry bool
}

// Parse before opening a database or reading the archive. Go's flag parser
// stops at a positional argument, even if --dry-run follows it.
func parseBackupOptions(args []string) (backupOptions, error) {
	var opts backupOptions
	if len(args) == 0 || args[0] != "backup" && args[0] != "restore" {
		return opts, errors.New("usage: backup|restore --archive PATH --go-frozen [--dry-run]")
	}
	opts.restore = args[0] == "restore"
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.StringVar(&opts.path, "archive", "", "encrypted backup archive path")
	flags.BoolVar(&opts.frozen, "go-frozen", false, "Go API writes and workers have been stopped")
	flags.BoolVar(&opts.dry, "dry-run", false, "restore all rows in a transaction and roll back")
	if err := flags.Parse(args[1:]); err != nil {
		return opts, err
	}
	if flags.NArg() != 0 {
		return opts, errors.New("unexpected positional argument. Use --go-frozen or --go-frozen=true and --dry-run for a preview")
	}
	if opts.path == "" {
		return opts, errors.New("--archive is required")
	}
	if !opts.frozen {
		return opts, errors.New("--go-frozen is required after stopping API writes and workers")
	}
	if !opts.restore && opts.dry {
		return opts, errors.New("--dry-run is available for restore")
	}
	return opts, nil
}

func (opts backupOptions) execute(ctx context.Context, s *store.Store, box *cryptobox.Box) error {
	var report backup.Report
	var err error
	if !opts.restore {
		var snapshot backup.Snapshot
		snapshot, report, err = backup.Capture(ctx, s, opts.frozen)
		if err == nil {
			err = backup.Write(opts.path, box, snapshot)
		}
	} else {
		var snapshot backup.Snapshot
		snapshot, err = backup.Read(opts.path, box)
		if err == nil {
			report, err = backup.Restore(ctx, s, snapshot, opts.frozen, opts.dry)
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}
