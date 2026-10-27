package llmrec

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain 持有跨包测试套件锁 7337741002（与 db/agent/server/evidence 同一把）：
// llmrec 的 PG 用例会调用 db.Open，而 db.Open 每次都会重跑 schema.sql。不持锁时
// 这段 DDL 会和正在跑的 db/agent/server 用例抢表锁，偶发 deadlock（40P01）。
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
		// 没有数据库配置：需要 PG 的用例自己 skip。
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
