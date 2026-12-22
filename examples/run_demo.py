#!/usr/bin/env python3
"""一键演示：合成工程从扫到对账，全流程真跑一遍。

    python3 examples/run_demo.py
    python3 examples/run_demo.py /tmp/demo-out   # 产物写这

examples/sample-app/ 是个假工程（Android build.gradle +
iOS Podfile.lock，坐标和 pod 名是真的），declared.csv
是故意填错的申报表：漏了 Bugly，友盟的隐私链接空着。
演示依次跑 scan、生成申报表、check 对账（这步该红，
exit 1）、check --fix 修表、拿修好的表再 check（该绿）、
privacy 出海外隐私标签草稿。每步打印的都是真命令真
输出，exit code 跟预期对不上脚本自己先报错退出——
演示要是跟工具实际行为脱节，宁可当场红，别演假的。

没装 cn-sdk-atlas 也能跑：脚本用仓库根目录当
PYTHONPATH 跑 python -m cn_sdk_atlas。装好了把命令里
的 python3 -m cn_sdk_atlas 换成 cn-sdk-atlas 一样。
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample-app"


def run(step, note, args, expect):
    print(f"\n=== {step}：{note} ===")
    shown = " ".join(args)
    print(f"$ python3 -m cn_sdk_atlas {shown}")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + \
        env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-m", "cn_sdk_atlas", *args],
        cwd=ROOT, env=env, capture_output=True, text=True)
    if proc.stdout.strip():
        print(proc.stdout.rstrip())
    if proc.stderr.strip():
        print(proc.stderr.rstrip(), file=sys.stderr)
    print(f"[exit {proc.returncode}]")
    if proc.returncode != expect:
        print(f"演示跟实际对不上：这步预期 exit {expect}，"
              f"实际 {proc.returncode}，先修工具或演示，"
              "别凑合看。", file=sys.stderr)
        raise SystemExit(1)
    return proc


def main(argv):
    out_dir = Path(argv[1]) if len(argv) > 1 else Path(
        tempfile.mkdtemp(prefix="cn-sdk-atlas-demo-"))
    out_dir.mkdir(parents=True, exist_ok=True)
    fixed = out_dir / "declared-fixed.csv"
    sample = "examples/sample-app"
    declared = f"{sample}/declared.csv"

    print("合成工程在 examples/sample-app/：Android 接了"
          "极光、友盟统计、Bugly，iOS 同样三个。")
    print("declared.csv 是故意填错的：漏了 Bugly，"
          "友盟隐私链接空着。看它怎么被逮出来。")

    run("第 1 步", "扫工程目录，Android+iOS 清单合并",
        ["scan", sample], expect=0)
    run("第 2 步", "直接生成要交的申报表",
        ["scan", sample, "--format", "declaration"],
        expect=0)
    run("第 3 步", "拿故意填错的表对账，这步就该红",
        ["check", sample, declared], expect=1)
    run("第 4 步", "check --fix 把修好的表写出来",
        ["check", sample, declared, "--fix", str(fixed)],
        expect=0)
    print(f"\n--- {fixed} ---")
    print(fixed.read_text(encoding="utf-8").rstrip())
    run("第 5 步", "拿修好的表再对一遍，这次该绿",
        ["check", sample, str(fixed)], expect=0)
    run("第 6 步", "顺手出 Apple/Google 隐私标签草稿",
        ["privacy", sample], expect=0)

    print(f"\n演示跑完，6 步 exit code 都对。修好的申报表"
          f"在 {fixed}，打开看一眼再决定交不交——"
          "指纹匹配不是铁证，丑话 README 里都写了。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
