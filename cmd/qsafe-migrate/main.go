// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Command qsafe-migrate applies the embedded Postgres migrations.
//
//	qsafe-migrate [up|down|status]   (database from -database-url or QSAFE_DATABASE_URL)
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qsafe/store"
)

func main() {
	dbURL := flag.String("database-url", os.Getenv("QSAFE_DATABASE_URL"), "Postgres URL")
	flag.Parse()
	cmd := flag.Arg(0)
	if cmd == "" {
		cmd = "up"
	}
	if err := run(cmd, *dbURL); err != nil {
		fmt.Fprintln(os.Stderr, "qsafe-migrate:", err)
		os.Exit(1)
	}
}

func run(cmd, url string) error {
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
