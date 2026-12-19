"""用实际配置解析器和模拟服务复核治理示例，全程不访问上游。"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_common import ConfigSpec, Exit, Failure, MockService

ROOT = Path(__file__).resolve().parents[1]


class GovernanceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        env = patch.dict(os.environ, {"NASVIS_CONFIG_DIR": tmp.name}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_examples_are_isolated_by_site(self):
        env = self.directory / "env"
        env.write_bytes((ROOT / "examples/env.example").read_bytes())
        env.chmod(0o600)

        def preview(spec, *args):
            service = MockService()
            service.spec = spec
            service.args = service.parse(["--dry-run", "call", "find", *args])
            plan = service.dispatch("find", {})
            self.assertEqual(service.config.key, "REPLACE_ME")
            self.assertNotIn(service.config.key, str(plan))
            return plan["url"]

        pve = ConfigSpec("pve", "PVE", auth="API_TOKEN", split_token=True)
        deck = ConfigSpec("115deck", "DECK115")
        for spec, site in (
            (pve, "compute"),
            (deck, "drive"),
            (ConfigSpec("moviepilot", "MP"), "media"),
            (ConfigSpec("qnap", "QNAP"), "storage"),
            (ConfigSpec("portainer", "PORTAINER"), "containers"),
            (ConfigSpec("rollbook", "ROLLBOOK", auth="KEY"), "inventory"),
        ):
            with self.subTest(service=spec.service):
                self.assertEqual(preview(spec), f"https://{site}.example.invalid")
                with self.assertRaises(Failure) as missing:
                    preview(spec, "--profile", "backup")
                self.assertEqual(missing.exception.code, Exit.CONFIG)

        with env.open("ab") as stream:
            stream.write(b"\n" + (ROOT / "examples/profiles.env.example").read_bytes())
        for spec, site in ((pve, "compute"), (deck, "drive")):
            url = preview(spec, "--profile", "backup")
            self.assertEqual(url, f"https://{site}-backup.example.invalid")

    def test_four_scenarios_at_cli_boundary(self):
        # 对话中的授权由 Agent 核实。这里只验证服务入口能观察到的动作和停止条件。
        os.environ.update(SAMPLE_URL="https://lab.example.invalid", SAMPLE_API_KEY="REPLACE_ME")
        service = MockService()

        def dispatch(name, arguments, *flags):
            service.args = service.parse(["call", name, *flags])
            return service.dispatch(name, arguments)

        with patch.object(service, "connect") as connect, patch.object(service, "execute") as execute:
            dispatch("find", {})
            self.assertEqual(execute.call_args.args[0], "find")
            execute.reset_mock()
            connect.reset_mock()

            plan = dispatch("start", {"id": 42}, "--dry-run")
            self.assertEqual(plan["level"], "L1")
            execute.assert_not_called()
            connect.assert_not_called()
            # 合成情景已授权对该目标启动一次，再用只读查询复核。
            dispatch("start", plan["arguments"])
            dispatch("find", {"id": 42})
            self.assertEqual([call.args[0] for call in execute.call_args_list], ["start", "find"])

            execute.reset_mock()
            connect.reset_mock()
            for name, args in (("remove", {"node": "lab", "id": 42}), ("account", {})):
                with self.subTest(name=name), self.assertRaises(Failure) as refusal:
                    dispatch(name, args)
                self.assertEqual(refusal.exception.code, Exit.SAFETY)
            execute.assert_not_called()
            connect.assert_not_called()
