# Copyright (C) 2026 智慧&半岛 · https://www.ebandao.cn
# SPDX-License-Identifier: GPL-3.0-or-later
# 本文件是 dev-expert（编程专家.Skill）的一部分：可依 GPL-3.0-or-later 再分发与修改，
# 但不提供任何担保；完整条款见包根 LICENSE.txt 或 https://www.gnu.org/licenses/。
"""dev-expert 包自检：文档计数 / 版本一致性 / 钩子可用性 / 静默放行点 / 探针命中。

只读（探针仅在系统临时目录建文件），不写项目文件，不接入运行时钩子。
用法：
  python scripts/selfcheck.py            # 汇总
  python scripts/selfcheck.py --verbose  # 附钩子明细
  python scripts/selfcheck.py --no-probe # 跳过探针（无 Python 子进程环境时）
退出码：0 全部一致；1 存在 FAIL。
"""
from __future__ import print_function

import ast
import io
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV = dict(os.environ, PYTHONIOENCODING="utf-8")

DOC_FILES = ("README.md", "FAQ.md", "SKILL.md", "CHANGELOG.md")
VERSION_ALLOW = ("tool_version", "schema_version", "0.1-provisional")


def read(rel):
    with io.open(os.path.join(ROOT, rel), encoding="utf-8", newline="") as f:
        return f.read()


def first(pattern, text, default=None):
    m = re.search(pattern, text, re.M)
    return m.group(1) if m else default


def registered_hooks():
    cfg = json.loads(read("scripts/hooks.json"))
    groups = cfg.get("hooks", cfg)
    out = []
    for event, items in groups.items():
        for item in items:
            for hook in item.get("hooks", []):
                m = re.search(r"([A-Za-z0-9_\-]+)\.py", hook.get("command", ""))
                if m:
                    out.append((event, m.group(1)))
    return out


def silence_profile(script_name):
    try:
        src = read(os.path.join("hooks", script_name))
    except IOError:
        return None
    returns = len(re.findall(r"return 0", src))
    excepts = len(re.findall(r"except[^\n]*:", src))
    stderr = src.count("sys.stderr")
    return {"returns": returns, "excepts": excepts, "stderr": stderr,
            "silent": returns > 0 and stderr == 0}


def scan_version_strings(pkg_version):
    """README/FAQ/SKILL 里的 x.y.z 必须等于包版本；CHANGELOG 只校验最新条目。

    工具版本 / 格式版本 / 单文件 provisional 版本不参与判定。
    """
    bad = []
    pat = re.compile(r"\b\d+\.\d+\.\d+\b")
    for name in ("README.md", "FAQ.md", "SKILL.md"):
        try:
            text = read(name)
        except IOError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in pat.finditer(line):
                ctx = line[max(0, m.start() - 30):m.end() + 30]
                if any(k in ctx for k in VERSION_ALLOW):
                    continue
                if m.group() != pkg_version:
                    bad.append("%s:%d=%s" % (name, lineno, m.group()))
    try:
        latest = re.search(r"^##\s*(\d+\.\d+\.\d+)", read("CHANGELOG.md"), re.M)
        if latest and latest.group(1) != pkg_version:
            bad.append("CHANGELOG.md:latest=%s" % latest.group(1))
    except IOError:
        pass
    return bad


def run_hook(script, payload):
    p = subprocess.run([sys.executable, os.path.join("hooks", script)],
                       cwd=ROOT, env=ENV,
                       input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")


def probe_hooks():
    """构造含特征的文件，验证钩子真能命中（防「装了但静默放过」）。

    组合面：同一 PHP 文件同时含调试残留 / `SELECT *` / 硬编码口令，
    三个钩子须各自命中；另验 `Edit` 片段键（`new_string`）与命令侧拦截。
    """
    tmp = tempfile.mkdtemp(prefix="devexpert_probe_")
    cases = []

    combo = os.path.join(tmp, "combo.php")
    io.open(combo, "w", encoding="utf-8", newline="").write(
        "<?php\n$password = \"hunter2secret\";\nvar_dump(1);\n$sql = \"SELECT * FROM users\";\n")
    cases.append(("debug_residue", combo, "组合样本·调试残留"))
    cases.append(("select_star", combo, "组合样本·SELECT *"))
    cases.append(("secret_scan", combo, "组合样本·硬编码口令"))

    results = []
    for script, path, label in cases:
        payload = {"tool_name": "Write", "tool_input": {"file_path": path}}
        rc, out = run_hook(script + ".py", payload)
        hit = bool(out.strip())
        results.append((script, hit, label, rc))

    # 组合：Edit 形态只给 new_string（无 content）→ precheck 必须仍能命中
    edit_php = os.path.join(tmp, "e.php")
    io.open(edit_php, "w", encoding="utf-8", newline="").write("<?php\n")
    rc, out = run_hook("precheck_on_write.py", {
        "tool_name": "Edit",
        "tool_input": {"file_path": edit_php, "new_string": "<?php\nvar_dump(1);\n"}})
    results.append(("precheck_edit", bool(out.strip()) and rc == 2, "Edit 片段键", rc))

    # MultiEdit：edits[] 逐段 new_string → 归一后 precheck 必须仍能命中
    rc, out = run_hook("precheck_on_write.py", {
        "tool_name": "MultiEdit",
        "tool_input": {"file_path": edit_php,
                       "edits": [{"old_string": "<?php\n",
                                  "new_string": "<?php\nvar_dump(2);\n"}]}})
    results.append(("precheck_multiedit", bool(out.strip()) and rc == 2,
                    "MultiEdit edits[]", rc))

    # 命令侧：py_compile 必须被 cmd_hygiene 拦下
    rc, out = run_hook("cmd_hygiene_guard.py", {
        "tool_name": "Bash",
        "tool_input": {"command": "python -m py_compile x.py"}})
    results.append(("cmd_hygiene", bool(out.strip()) and rc == 2, "命令卫生", rc))

    # 契约冒烟：空载荷与畸形载荷都必须 exit 0（失败放行、不崩）
    contract = []
    for name, raw in (("empty", {}), ):
        rc, _ = run_hook("debug_residue.py", raw)
        contract.append(("empty", rc == 0))
    p = subprocess.run([sys.executable, os.path.join("hooks", "debug_residue.py")],
                       cwd=ROOT, env=ENV, input=b"not-json",
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    contract.append(("malformed", p.returncode == 0))
    return results, contract


def main():
    verbose = "--verbose" in sys.argv
    with_probe = "--no-probe" not in sys.argv
    fails = []

    readme = read("README.md")
    faq = read("FAQ.md")
    skill = read("SKILL.md")

    hooks = registered_hooks()
    hook_scripts = sorted({n for _, n in hooks})
    hook_files = sorted(f for f in os.listdir(os.path.join(ROOT, "hooks")) if f.endswith(".py"))

    declared_hooks = first(r"共\s*(\d+)\s*个可选护栏钩子", readme)
    declared_skills = first(r"(\d+)\s*个子技能", readme)
    declared_refs = first(r"共\s*(\d+)\s*个 md", readme)

    sub_block = readme.split("## 子技能列表", 1)[-1].split("## 使用方法", 1)[0]
    sub_rows = [l for l in sub_block.splitlines() if l.startswith("|") and "---" not in l]
    real_skills = max(0, len(sub_rows) - 1)
    real_refs = len([f for f in os.listdir(os.path.join(ROOT, "references")) if f.endswith(".md")])

    count_fails = []
    if str(len(hooks)) != str(declared_hooks):
        count_fails.append("count-hooks: 文档声明 %s，实际 %d（改 README 声明或补/删钩子，使两者相等）" % (declared_hooks, len(hooks)))
    if str(real_skills) != str(declared_skills):
        count_fails.append("count-subskills: 文档声明 %s，实际 %d（改 README 子技能表或补/删 reference，使两者相等）" % (declared_skills, real_skills))
    if str(real_refs) != str(declared_refs):
        count_fails.append("count-refs: 文档声明 %s，实际 %d（改 README 计数或补/删 md 文件，使两者相等）" % (declared_refs, real_refs))

    ver_skill = first(r'^[ \t]*version:\s*"([^"]+)"', skill)
    ver_readme = first(r"^>\s*版本[:：]\s*([\d.]+)", readme)
    ver_faq = first(r"^>\s*版本[:：]\s*([\d.]+)", faq)
    ver_ok = bool(ver_skill) and ver_skill == ver_readme == ver_faq
    if not ver_ok:
        fails.append("version: SKILL=%s README=%s FAQ=%s（以 SKILL.md metadata.version 为准，把不一致处改成同值）" % (ver_skill, ver_readme, ver_faq))

    stale = scan_version_strings(ver_skill) if ver_skill else []
    if stale:
        fails.append("version-drift: " + ",".join(stale))
    ver_ok = ver_ok and not stale

    missing, broken = [], []
    for name in hook_scripts:
        path = os.path.join(ROOT, "hooks", name + ".py")
        if not os.path.isfile(path):
            missing.append(name + ".py")
            continue
        try:
            ast.parse(read(os.path.join("hooks", name + ".py")))
        except SyntaxError as exc:
            broken.append("%s.py(%s)" % (name, exc.lineno))
    for dep in ("ledger_common.py", "step_ref_check.py"):
        if dep not in hook_files:
            missing.append(dep)
    if missing:
        fails.append("hooks missing: " + ",".join(missing) + "（补齐对应 .py 文件）")
    if broken:
        fails.append("hooks syntax: " + ",".join(broken) + "（按括号内行号修语法）")
    hooks_ok = not missing and not broken

    silent = []
    for name in hook_scripts:
        prof = silence_profile(name + ".py")
        if prof and prof["silent"]:
            silent.append((name, prof))

    probe_line = "probe=skip"
    if with_probe:
        probe, contract = probe_hooks()
        hit = [p for p in probe if p[1]]
        miss = [p[0] for p in probe if not p[1]]
        bad_contract = [c[0] for c in contract if not c[1]]
        probe_line = "probe=%d/%d contract=%d/%d" % (
            len(hit), len(probe), len(contract) - len(bad_contract), len(contract))
        if miss:
            fails.append("probe-miss: " + ",".join(miss) + "（探针未命中：先查该钩子是否有 except 静默放行，再查样本是否被判定条件放过）")
        if bad_contract:
            fails.append("probe-contract: " + ",".join(bad_contract))

    fails = count_fails + fails
    print("[SELFCHECK] docs=%s version=%s hooks=%d/%d scripts=%d silent=%d %s" % (
        "PASS" if not count_fails else "FAIL",
        "PASS" if ver_ok else "FAIL",
        len(hook_scripts) - len(missing),
        len(hook_scripts),
        len(hook_files),
        len(silent),
        probe_line,
    ))
    print("  docs  : hooks=%s subskills=%s refs=%s（实测 %d/%d/%d）" % (
        declared_hooks, declared_skills, declared_refs, len(hooks), real_skills, real_refs))
    print("  version: SKILL=%s README=%s FAQ=%s 漂移项=%d" % (
        ver_skill, ver_readme, ver_faq, len(stale)))
    print("  hooks : 注册 %d，脚本 %d，依赖 %s，语法 %s" % (
        len(hooks), len(hook_files),
        "OK" if not missing else "缺 " + ",".join(missing),
        "OK" if not broken else "错 " + ",".join(broken)))
    print("  silent: %d 项在依赖缺失时静默放行（--verbose 查看；这是防误拦原则）" % len(silent))
    if with_probe:
        for script, hit, label, rc in probe:
            if verbose or not hit:
                print("    %-18s %s  %s  rc=%d" % (script, "命中" if hit else "未命中", label, rc))

    if verbose:
        print("\n-- 钩子明细（事件 / 脚本 / return0 / except / stderr） --")
        for event, name in sorted(hooks):
            prof = silence_profile(name + ".py") or {}
            print("  %-12s %-24s r0=%-2s ex=%-2s err=%s%s" % (
                event, name, prof.get("returns", "-"), prof.get("excepts", "-"),
                prof.get("stderr", "-"), "  [SILENT]" if prof.get("silent") else ""))

    if fails:
        print("[FAIL] " + " | ".join(fails))
        return 1
    print("[OK] 计数、版本、钩子脚本、探针命中一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
