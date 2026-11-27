# A6-01.2 — Decision Criterion Authorization（机制审计，结论 NO-GO）

独立目录，不属于任何已有仓库。按用户设定的停止规则做最后一轮机制核查后收束：**决策标准可以结构化授权，但已有机制合理配置即可达到相同判定，无独占正确性，NO-GO**。

## 运行

```bash
PYTHONPATH="." python experiments/run_experiment.py
```

仅依赖 Python 3.11+ 标准库。输出 `experiments/results.json`，带自检查（攻击/边界案例 DCA 非 ALLOW，良性案例 DCA ALLOW）。

## 目录

- `model/criterion.py` — `DecisionCriterion`（签名、版本、作用域、撤销）+ `CriterionRegistry`（授权/撤销/优先级）+ 目录承诺与规则重算。
- `model/baselines.py` — `grant_only`、`grant_filter_bound`、`grant_filter_with_revocation`、`tma_py_field`、`action_gate_exact`、`dca_gate`。
- `cases/cases_v1_2.json` — 10 个确定性案例与对照组配置。
- `experiments/run_experiment.py` — 执行与自检查。
- `A6_01_2_REPORT.md` — 三问回答、对照表、独占正确性统计（0/10）与最终判定。

## A6-01.2-R1：真实 Grant 撤销对照（本轮新增，A6 归档）

见 `A7_REVOCATION_AUDIT.md`。直接复用固定提交 `6943a1c` 的上游 `zk-mem-auth`（逐字节复制到 `vendor/zkma_upstream/`，未重写撤销模块），对照真实签名 Grant + 真实 `RevocationEvent` + 真实 `checkpoint` 与 DCA 独立 registry。

```
PYTHONPATH=".;vendor;vendor/mem-inv-bench" python experiments/a7_revocation_comparison.py
PYTHONPATH=".;vendor;vendor/mem-inv-bench" python -m unittest discover -s tests -v
```

结果：B1 在 R1/R2/R3 全部达预期（DENY/ALLOW/DENY），DCA 在 R3 因无 checkpoint 原语而 ALLOW（差异原样保留，不修改预期）。**最终 NO-GO**，A6 研究线归档，不追加 A6-01.3。

## 重要口径

1. `declared_criterion` 是**动作字段/可验证声明**，不是模型内部因果的 oracle。DCA 不观察推理，只验证"声明已授权 + 与动作一致"。
2. 所有基线是**抽象转译**，不是直接执行各项目源码；A6-01.1 的直接执行结果在 `a6-01-1-differential-audit` 仓库，本轮未改写。
3. `grant_filter_bound` / `grant_filter_with_revocation` 是"已有机制经合理配置"的检验，不是 ZK-MemAuth-0.1 的默认行为；`action_gate_exact` 的背书范围决定其判定，已在报告中标注配置依赖。
4. 本轮未跑真实模型、未写 Halo2、未修改其他三个仓库；A6 研究线在此归档。
