"""examples/ 一键演示：合成工程真扫真对账。

演示要是跟工具实际行为脱节（exit code 变了、SDK
认不出了、修好的表对不过），这里先红，别让 README
里贴的演示变成演的。
"""

import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import load_dataset, scan_any_detailed
from cn_sdk_atlas.cli import main

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample-app"
SDKS = load_dataset()


class SampleAppTest(unittest.TestCase):
    def test_scan_finds_three_sdks(self):
        result = scan_any_detailed(SAMPLE, SDKS)
        self.assertEqual(
            {m.sdk["id"] for m in result.matches},
            {"jpush", "umeng-analytics", "bugly"})
        self.assertTrue(all(m.confidence == "high"
                            for m in result.matches))

    def test_declared_csv_is_deliberately_wrong(self):
        # 漏 Bugly + 友盟链接空着，check 必须红；
        # 哪天有人把 declared.csv 顺手填对了，演示
        # 第 3 步就演不下去了，这里提醒他
        code = main(["check", str(SAMPLE),
                     str(SAMPLE / "declared.csv")])
        self.assertEqual(code, 1)


class RunDemoTest(unittest.TestCase):
    def test_demo_runs_end_to_end(self):
        with TemporaryDirectory() as td:
            out = Path(td) / "out"
            proc = subprocess.run(
                [sys.executable,
                 str(ROOT / "examples" / "run_demo.py"),
                 str(out)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            # 第 3 步该红、其余该绿，脚本都验过了，
            # 这里再确认输出里真有这回事
            self.assertIn("[exit 1]", proc.stdout)
            self.assertIn("Bugly 崩溃", proc.stdout)
            self.assertIn("检出但未申报", proc.stdout)
            fixed = (out / "declared-fixed.csv").read_text(
                encoding="utf-8")
            self.assertIn("Bugly 崩溃", fixed)
            self.assertIn("https://www.umeng.com/policy",
                          fixed)

    def test_demo_works_from_other_cwd(self):
        # 没装包、从别的目录跑也行，脚本自己找仓库根
        with TemporaryDirectory() as td:
            proc = subprocess.run(
                [sys.executable,
                 str(ROOT / "examples" / "run_demo.py"),
                 str(Path(td) / "out")],
                cwd=td, capture_output=True, text=True,
                timeout=120)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
