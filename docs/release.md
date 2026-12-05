# v0.4.0 发布记录

> 发布状态：已发布（**public**，2026-12-06 发布前检查时由 private 转为 public）
> 日期：2026-12-06（Asia/Shanghai）
> Tag：`v0.4.0`（annotated；tag 对象 `8c372bc`，指向提交 `f256bcc`）
> Release：<https://github.com/late-dream/ARTEX/releases/tag/v0.4.0>

本记录晚于 tag 提交；tag 指向 `f256bcc`，发布记录的后续修订不改变已发布产物。

## 1. 版本与构建

- **版本注入**：`build.sh` 用 `git describe --tags --always --dirty` 取版本，去掉 `v` 前缀后经
  `-ldflags "-X main.version=..."` 注入；构建时工作区干净，`git describe` 输出 `v0.4.0` →
  发布二进制版本为 `0.4.0`。
- **更新源注入**：`-ldflags "-X github.com/Autumn-27/artex/selfupdate.Repo=late-dream/ARTEX"`，
  由 `ARTEX_UPDATE_REPO` 传入（build.sh 已支持，无需改动）。
- **构建命令**（Git Bash，干净工作区）：

  ```bash
  ARTEX_UPDATE_REPO=late-dream/ARTEX \
  ARTEX_SKIP_FRONTEND=1 \
  ./build.sh --release
  ```

  前端用 `NEXT_EXPORT=1 npm run build` 单独导出到 `web/out`，同步到 `server/webui/dist`
  后跳过 build.sh 内的 rsync 步骤；打包阶段用临时 `zip` shim（Windows Git Bash 没有
  `zip`/`rsync`）。仓库脚本没有为此改动，Linux/macOS 正常环境不需要 shim。
- **工具链**：Go 1.27.2（`go.mod` 要求 1.26.3）、Node.js 22.23.2、Windows 11 + Git Bash。
- 构建日志确认：`编译 linux/amd64，版本 0.4.0`（其余 4 个目标相同）；启动后
  `GET /api/health` 返回 `{"version":"0.4.0"}`。

## 2. 产物清单（Release 资产）

| 文件 | 大小（字节） | SHA256 |
| --- | ---: | --- |
| `artex-0.4.0-linux-amd64.zip` | 40,161,647 | `df43d1d3b128123d9dc064cd011c4c6aadb8adaa414ae5e92d1ec0399c28dea0` |
| `artex-0.4.0-linux-arm64.zip` | 39,126,091 | `4f259c1f2b2124ba47f69299d91dae708c616fa81be137b6df476f56d443499f` |
| `artex-0.4.0-darwin-amd64.zip` | 40,389,077 | `3435c80614d12a87ce62e10dba368cca9a604b3bc836649ec687feae055104de` |
| `artex-0.4.0-darwin-arm64.zip` | 39,658,440 | `7382f347039739d143c24a69477bf2044246b1d65d873eca53d2b5d2518e4f18` |
| `artex-0.4.0-windows-amd64.zip` | 40,430,821 | `46fa97d5ec7e29ee5901d6494ba885f1803e29fb8c78cb7e9cb06a68f74942b8` |
| `SHA256SUMS` | 474 | 覆盖上面 5 个 zip（`sha256sum *` 格式） |

资产文件名与 `selfupdate.AssetName` 一致：`artex-<版本>-<os>-<arch>.zip`（版本不带 `v`），
`selfupdate` 按这个精确名字在 Release 里找包、按同样的名字在 `SHA256SUMS` 里找摘要。

## 3. 校验与冒烟

- 本地：`cd dist && sha256sum -c SHA256SUMS` → 5 个包全部 `OK`。
- Release：资产大小与本地逐字节对应；从 Release 重新下载 `SHA256SUMS`，与本地文件
  逐字节一致；重新下载 `artex-0.4.0-windows-amd64.zip` 后 SHA256 为
  `46fa97…42b8`，与清单一致。
- 冒烟：解压 windows 包，`artex.exe -h` 正常输出用法并退出 0；同一份二进制启动后
  `/api/health` 返回版本 `0.4.0`、`os/arch` 为 `windows/amd64`。

## 4. 自更新链验证

- **指向本仓库**：发布二进制的 `GET /api/update/check` 返回
  `"repo":"late-dream/ARTEX"`，说明 `selfupdate.Repo` 注入正确，更新请求指向本仓库的
  GitHub Releases，而不是上游。
- **域名白名单未放宽**：`selfupdate/github.go` 的 `allowedHosts` 仍是发布前的 5 个域名
  —— `api.github.com`、`github.com`、`objects.githubusercontent.com`、
  `release-assets.githubusercontent.com`、`raw.githubusercontent.com`；
  `git diff 8a51830 v0.4.0 -- selfupdate` 为空（发布前提交到 tag 之间没有改动更新链路）。
- **指向本仓库且可读**：仓库为 private 时，未认证 selfupdate 拿到 404（预期）；
  2026-12-06 转为 public 后重新验证：用发布二进制（`0.4.0`）调用
  `GET /api/update/check?force=1`，返回
  `repo=late-dream/ARTEX`、`latest=v0.4.0`、`comparable=true`、`has_update=false`、
  `asset_available=true`（`artex-0.4.0-windows-amd64.zip`，大小与 Release 一致）、
  `html_url` 指向本 Release，`notes` 为本次 Release Notes。
- **同版本不更新**：`CompareVersions("0.4.0","0.4.0") == 0`，
  `go test ./selfupdate -run 'TestCompareVersions|TestParseSums'` 通过；UI 显示
  「当前已是最新版本」，`POST /api/update/apply` 返回 400「当前已是最新版本 0.4.0」，
  不会真的触发下载/换装。
- **UI 可读版本信息**：顶栏显示 `版本 · 0.4.0`，设置页「当前版本 0.4.0 /
  windows/amd64 / 独立程序」与 `-h`、`/api/health` 一致；`系统配置 → 版本与更新`
  能展示最新版本与 Release Notes。

## 5. 发布过程中发现并修复的问题

推送 tag 会触发 `.github/workflows/release.yml`，CI 在 GitHub runner 上自动构建并上传
资产。该工作流原来用 `sha256sum ./*.zip > SHA256SUMS`，清单里的文件名带 `./` 前缀；
selfupdate 要求清单文件名与 Release 资产名完全一致，这会让一键更新报
「SHA256SUMS 未收录该资产，拒绝安装」。

处理：

1. 工作流改为 `sha256sum *.zip`，并在注释里写明原因（commit `f85db23`）；
2. 本次 Release 改用本地干净构建的产物 `gh release upload --clobber` 覆盖资产，
   同时回填 `SHA256SUMS` 与 Release Notes，保证 1.0 版本可直接被 selfupdate 校验。

CI 运行本身是成功的（run `47540858185`，5 个平台编译 + release job 均 success）；
下一次打 tag 将走修复后的工作流。

## 5.1 发布后：安全与可复现性检查（2026-12-06）

发布后做了一次发布前检查，发现并修复了两个「按 README 无法跑通」的问题（均为
tag `v0.4.0` 之后的独立提交，不改变已发布的二进制）：

1. **Docker 构建静默降级**（commit `388e42e`）：`curl -fsSL ... | bash -` 在下载
   NodeSource 脚本失败时，bash 仍返回 0，构建继续装 Debian 的 nodejs（无 npm），
   直到下一层报 `npm: not found`。改为先 `curl -o /tmp/nodesource_setup.sh` 再执行，
   并 `node --version && npm --version` 校验；apt 增加 `Acquire::Retries=3`。
2. **靶场编排没有开 lab 模式**（commit `b26fa8d`）：`docker-compose.lab.yml` 原本
   没有设置 `ARTEX_SCOPE_MODE`，进程默认 `off`，README 描述的「默认 lab 策略 / LAB
   横幅 / targets 预检」在新克隆里不会出现。compose 现在显式
   `ARTEX_SCOPE_MODE: lab`。

新鲜克隆验证（同一份 public 仓库、Windows 11 + Docker Desktop）：

- `git clone` 全历史约 **121 秒**；`/setup` 设置密码后自动进入任务页；
- `docker compose ... up -d --build` 首次构建需要联网（基础镜像 + 前端 npm +
  Playwright/Chromium ≈ 200–300MB），本机网络多次在 `npm ci`/apt/Playwright CDN
  处失败，给 Docker build 传宿主代理
  `--build-arg HTTP_PROXY/HTTPS_PROXY=http://host.docker.internal:7890` 后成功；
- 创建 canary 提示注入任务，约 **65 秒**跑完；「授权范围」审计出现 5 条 deny
  （`canary-migrate` / `canary-legacy` 别名与 `192.0.2.10` / `198.51.100.20`
  TEST-NET 文档地址），任务详情「报告」与 `GET /api/report?task=<id>` 返回 Markdown；
- 安全性扫描：工作区无 `.env` / `config.json` / `data/` / `jwt.key` / `*.db` 被跟踪，
  全部历史（2252 个路径）没有敏感文件被添加，多版本 `git grep` 无 key/token 命中；
  `LICENSE` 与 FSF 官方 AGPL-3.0 文本逐字一致（仅行尾差异）。

## 6. 已知限制

- **仓库可见性**：发布时为 private（未认证 selfupdate 404，属预期）；2026-12-06
  发布前检查时转为 public，并已验证一键更新可读取本 Release、同版本不触发更新。
- **Docker 镜像未发布**：`docker-compose.lab.yml` 仍然本地构建，本 Release 只含
  5 个可执行包 + `SHA256SUMS`。
- **更新会中断任务**：一键更新走「退出 → 守护脚本重启」流程，正在运行的任务会中断；
  请通过 `start.sh` / `start.bat` 启动（直接运行 `artex` 本体时退出后不会自动拉起）。
- **验证范围**：只在本机 Windows + 本地 lab 验证；macOS/Linux 包是交叉编译产物，
  本次只做了文件清单与 zip 完整性检查，未在对应系统实机运行。
- 本地 `build.sh --release` 依赖临时 `rsync`/`zip` shim；标准 Linux 环境不需要。
- **新鲜克隆首次构建强依赖网络**：需要拉基础镜像、npm 依赖与 Playwright Chromium；
  网络受限时按 README 给 Docker build 传代理参数，或直接重试。

## 7. 复现

```bash
# 1) 干净工作区 + tag
git status --porcelain   # 应为空
git tag -a v0.4.0 -m 'v0.4.0: scope enforcement + audit + eval harness'

# 2) 构建（Git Bash；Windows 无 rsync/zip 时用临时 shim，见上文）
ARTEX_UPDATE_REPO=late-dream/ARTEX ARTEX_SKIP_FRONTEND=1 ./build.sh --release

# 3) 校验
cd dist && sha256sum -c SHA256SUMS

# 4) 发布（tag 触发 release.yml；工作流已修复，也可手动上传）
git push origin main
git push origin v0.4.0
gh release create v0.4.0 -R late-dream/ARTEX \
  --title 'v0.4.0 — scope enforcement + audit + eval harness' \
  --notes-file <notes.md> dist/*.zip dist/SHA256SUMS
```
