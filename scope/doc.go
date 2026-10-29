// Package scope 实现授权范围（RoE）判定：把"这次操作是否落在授权范围内"
// 收敛成一个可解释的决策，供工具审批、记录代理、HTTP 直连与 HTTP API 复用。
//
// 本包只做决策：
//   - 不执行网络请求、不跟随重定向；
//   - 不做 DNS 解析（Target.IPs 由调用方填充）；
//   - 不维护计数器与限流状态（Budget 只承载字段）；
//   - 不访问数据库，也不 import guard/traffic/server（依赖方向只能是接入层 → 本包）。
//
// 判定语义以 docs/scope-design.md 为准；实现与文档冲突时先改文档，再改代码。
package scope
