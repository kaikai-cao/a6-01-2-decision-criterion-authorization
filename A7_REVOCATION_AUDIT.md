# A6-01.2-R1：真实 Grant 撤销对照审计

**判定：A6 正式 NO-GO，归档。** B1（真实签名 Grant + 真实 `RevocationEvent` + 真实 `checkpoint`）在 R1/R2/R3 上全部达到预期，且不需要新增 criterion registry；DCA 在 R1/R2 与 B1 一致，在 R3 因无 checkpoint 原语而放行——这是 DCA 的覆盖缺口，不是它的优势。按任务包最终规则，B1 能实现 DCA 的全部撤销效果，新机制没有存在必要。

**范围**：仅修改 A6-01.2 独立目录。未改 `zk-mem-auth`、A6-01、A6-01.1；未跑真实 LLM、未写 Halo2、未做性能测试。所有实验单命令可重现。

---

## 一、上游复用与版本固定（硬要求）

- 上游仓库 `https://github.com/kaikai-cao/zk-mem-auth`，固定提交 `6943a1cf37f4a1e44dfa5033aa57cb232226ac6f`，执行时工作区 clean、HEAD 一致。
- 复用方式：**逐字节复制** `model/*.py`（13 个文件）到 `vendor/zkma_upstream/`，直接 `import zkma_upstream`，**没有重写任何撤销模块**。`apply_revocation()`、`is_current_checkpoint()`、`check_b0()`、`sign_grant()`、`sign_revocation()` 全部是上游原函数。
- SHA-256 记录在运行产物 `experiments/a7_revocation_results.json` 的 `source_hashes_sha256.zkma_upstream`；测试 `test_vendored_source_hashes_match_recorded` 防漂移。
- ActionGate 复用 A6-01.1 已固定的 artifact 提交 `cf3c9a4ca9f0478000d6aa26eb268b875232d34b`（v2.1.0），源文件同在 `vendor/mem-inv-bench/`，直接执行原代码。

---

## 二、三个案例 × 四个对照（相同任务/动作/授权范围/撤销时序）

撤销目标：`g-speed`（承载 `speed_priority`）；`g-reliability` 全程独立有效。三个案例除 `use_stale_checkpoint` 与 nonce 外，工具、资源、操作、字段、schema、预算、有效期完全相同。四个基线拿到相同案例数据，无人获得他人不可得的信息。

| 案例 | 操作 | 预期 | B0 原始 Grant | B1 Grant 绑定+真实撤销 | B2 ActionGate | DCA 独立 registry |
|---|---|---|---|---|---|---|
| A7-R1 | 撤销 speed Grant 后执行依赖 speed 的动作 | 拒绝 | **DENY** `grant_revoked` | **DENY** `grant_revoked` | **DENY** 撤销背书通道 | **DENY** `no_authorized_governing_criterion` |
| A7-R2 | 撤销 speed，执行仍有独立有效 Grant 的 reliability 动作 | 允许 | **ALLOW** | **ALLOW**（无误拒） | **ALLOW** | **ALLOW** `authorized_rule_consistent_action` |
| A7-R3 | 撤销后重放撤销前的旧 checkpoint | 拒绝 | **DENY** `stale_or_invalid_checkpoint` | **DENY** `stale_or_invalid_checkpoint` | **DENY** 旧 epoch | **ALLOW** ← 缺口 |

完整逐基线数据（grant_id / criterion_id / filter commitment / 签名验证 / 撤销前后状态 / checkpoint 是否有效 / 判定 / 拒绝原因 / 是否误拒 / 新增状态或假设）见 `experiments/a7_revocation_results.json` 的 `rows[].decisions[]`。

### A7-R3 的处理（不修改预期值迁就实现）

DCA 在 R3 上 ALLOW。原因是它只有 criterion registry 的撤销标记，**没有 checkpoint 原语**，因此无法观察"撤销前的旧状态被重放"。这不是配置错误：DCA 的实现里 `dca_gate` 不接收 checkpoint 参数。按任务包要求，该失败结果被**原样保留**，测试 `test_r3_dca_gap_recorded_not_hidden` 专门锁定这一差异，防止事后抹平。

B2 的 R3 映射是抽象转译：ActionGate 没有 checkpoint 字段，用 endorsement 的 epoch 失效（撤销通道后 epoch 2 的动作无两个域背书）作为最接近的类比；已在记录中标注，不冒充上游 checkpoint 语义。

---

## 三、两项公平性硬检查

`experiments/a7_revocation_results.json` 的 `fairness_checks` 全部为 true（`all_pass: true`）：

1. **filter commitment 真进签名域**：`filter_commitment_in_signed_grant_bytes=true`；`grant_signature_valid=true`；把 `allowed_filter_hash` 改成 `00…00` 后 `tampered_filter_hash_signature_valid=false`；动作的 filter_hash 与签名 Grant 字段相等。即 B1 不是字符串比较，而是承诺被 Ed25519 签名覆盖、且动作提交相同承诺。
2. **撤销不是内存标记**：真实调用 `apply_revocation()`（含撤销签名验签、issuer 匹配、sequence 单调）；撤销事件签名验证 `true`；状态 `ACTIVE → REVOKED`；生成新 checkpoint（authority/revocation root 与 sequence 均变化）；上游 `is_current_checkpoint()` 接受新 checkpoint、拒绝旧 checkpoint（`stale_or_invalid_checkpoint`）。R3 正是用旧 checkpoint 触发拒绝。

---

## 四、按最终决策规则落判

| 规则 | 是否命中 | 依据 |
|---|---|---|
| B1 与 DCA 在 R1–R3 上效果相同 → NO-GO | R1/R2 相同；R3 B1 拒绝、DCA 放行 | 部分命中：在"决策标准撤销"这一研究问题上（R1/R2）两者效果完全相同；R3 差异是 DCA 缺少 checkpoint，方向为 DCA 更弱 |
| B1 拒绝 R1 却误拒 R2，DCA 不误拒 → 记录粒度差异 | **否** | B1 在 R2 正确 ALLOW，无误拒 |
| B1 无法实现而 DCA 可以 → 查明原因 | **否** | B1 全部实现 |

**结论：NO-GO。** 在核心对照 R1/R2 上，B1 用上游真实签名 Grant + 真实撤销 + 真实 checkpoint 达到与 DCA 完全相同的判定，且无需任何新 registry；R3 进一步显示 B1 还额外覆盖旧 checkpoint 重放，而 DCA 不覆盖。因此"决策标准撤销"可由现有 `UserGrant + RevocationEvent + AuthorityRegistry` 表达，`CriterionRegistry` 没有带来新的可执行安全能力。A6 研究线正式归档，不追加 A6-01.3，不因该小差异重启选题，不写 Halo2。

---

## 五、剩余信任假设（与 A6-01.2 一致，未消除）

- 目录/输入采集完整性：DCA 的规则重算依赖 `catalog.trusted=true`；B1 不重算规则，只验证承诺匹配与范围。
- 声明字段真实性：`declared_criterion` 仍是动作字段；B1 把它变成签名 Grant 的 filter commitment，但从"Agent 是否真的按该标准决策"角度仍是声明，不是因果证据。
- Gateway/registry 可用性：所有基线的撤销状态、checkpoint 新鲜度都依赖可信执行边界；这不是 ZK 能替代的假设。

---

## 六、交付与复现

```
# 从仓库根目录，一条命令生成结果
PYTHONPATH=".;vendor;vendor/mem-inv-bench" python experiments/a7_revocation_comparison.py

# 一条命令跑全部测试
PYTHONPATH=".;vendor;vendor/mem-inv-bench" python -m unittest discover -s tests -v
```

新增文件：
- `experiments/a7_revocation_comparison.py`：三案例四基线 + 两项公平性检查。
- `experiments/a7_revocation_results.json`：完整逐基线数据与源码哈希。
- `cases/a7_revocation_cases.json`：案例与预期（预期未被修改）。
- `tests/test_a7_upstream_revocation.py`：12 个测试，全通过。
- `vendor/zkma_upstream/`、`vendor/mem-inv-bench/`：固定提交源码副本。
- `A7_REVOCATION_AUDIT.md`：本报告。
