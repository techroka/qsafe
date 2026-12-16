// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package main

// qsafe migrate applies, reverts or lists the embedded Postgres migrations.

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qsafe/store"
)

func runMigrate(args []string) error {
	cmds := map[string]func([]string) error{}
	for _, c := range []string{"up", "down", "status"} {
		cmds[c] = func(args []string) error {
			fs := flag.NewFlagSet(c, flag.ExitOnError)
			dbURL := fs.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
			fs.Parse(args)
			return migrateRun(c, *dbURL)
		}
	}
	return dispatch(args, cmds, migrateUsage)
}

func migrateUsage() {
	fmt.Fprintln(os.Stderr, `  qsafe migrate up|down|status [-database-url URL]   apply all / revert the last / list migrations (default QSAFE_DATABASE_URL)`)
}

func migrateRun(cmd, url string) error {
	if url == "" {
		return fmt.Errorf("QSAFE_DATABASE_URL or -database-url is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	switch cmd {
	case "up":
		done, err := store.MigrateUp(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("applied migrations: %v\n", done)
	case "down":
		v, err := store.MigrateDown(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("reverted migration: %d\n", v)
	case "status":
		applied, err := store.Status(ctx, pool)
		if err != nil {
			return err
		}
		ms, _ := store.Migrations()
		for _, m := range ms {
			fmt.Printf("%04d %-20s applied=%v\n", m.Version, m.Name, applied[m.Version])
		}
	default:
		return fmt.Errorf("unknown command %q (up|down|status)", cmd)
	}
	return nil
}
