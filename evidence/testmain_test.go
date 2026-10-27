package evidence

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain 先拿跨包套件锁 7337741002，再跑 db.Open（它每次都会重跑 schema.sql）。
// 顺序反过来会在锁外执行 DDL：`go test ./...` 里 db/agent/server/evidence/llmrec
// 并行启动，别的包正在跑用例时这边 CREATE OR REPLACE / DROP TRIGGER 会与它们的
// INSERT/DELETE 抢表锁，偶发 deadlock（SQLSTATE 40P01）。锁必须先于任何 DDL。
func TestMain(m *testing.M) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		os.Exit(m.Run())
	}
	os.Exit(runEvidenceSuite(m, dsn))
}

func runEvidenceSuite(m *testing.M, dsn string) int {
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.Ping(); err != nil {
		panic(err)
	}
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		panic(err)
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck

	// 持锁后再建池/跑 schema：本套件用例依赖 llm_usage 等表由 db.Open 建好。
	pg, err := db.Open(dsn)
	if err != nil {
		panic(err)
	}
	defer pg.Close()
	return m.Run()
}
