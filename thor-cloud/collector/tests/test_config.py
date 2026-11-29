import io
import json
import os
import shutil
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from thor_cloud import cli, config
from thor_cloud.spool import spool_name
from thor_cloud.state import State, StateError


class Config(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.creds = self.dir / "creds"
        self.creds.mkdir()
        (self.creds / config.CREDENTIAL_NAME).write_text("secret-key\n")
        self.env = {"CREDENTIALS_DIRECTORY": str(self.creds)}

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, text):
        path = self.dir / "collector.ini"
        path.write_text(text)
        return str(path)

    def test_durations(self):
        self.assertEqual(config.parse_duration("30s"), 30)
        self.assertEqual(config.parse_duration("5m"), 300)
        self.assertEqual(config.parse_duration("24h"), 86400)
        self.assertEqual(config.parse_duration("7d"), 604800)
        self.assertEqual(config.parse_duration("90"), 90)
        with self.assertRaises(config.ConfigError):
            config.parse_duration("5 minutes")

    def test_defaults_and_values(self):
        cfg = config.load(self.write("[thor_cloud]\n"), environ=self.env)
        self.assertEqual(cfg.url, "https://thor-cloud.nextron-services.com/api")
        self.assertEqual(cfg.api_key, "secret-key")
        self.assertIsNone(cfg.proxy)
        self.assertNotIn("secret-key", repr(cfg))
        cfg = config.load(self.write("[thor_cloud]\nurl = https://tenant.example/api/\n"
                                     "proxy = http://u:p%40ss@proxy:3128\n"), environ=self.env)
        self.assertEqual(cfg.url, "https://tenant.example/api")
        self.assertNotIn("p%40ss", repr(cfg))

    def test_unknown_sections_and_keys_are_errors(self):
        for text in ("[thor_cloud]\npage_size = 10\n", "[thor_cloud]\n[collector]\nsettle = 5m\n",
                     "[thor_cloud]\napi_key_file = /k\n"):
            with self.assertRaises(config.ConfigError, msg=text):
                config.load(self.write(text), environ=self.env)

    def test_https_required(self):
        with self.assertRaises(config.ConfigError):
            config.load(self.write("[thor_cloud]\nurl = http://example.com/api\n"), environ=self.env)
        cfg = config.load(self.write("[thor_cloud]\nurl = http://mock:8080/api\nallow_insecure_http = true\n"),
                          environ=self.env)
        self.assertEqual(cfg.url, "http://mock:8080/api")

    def test_url_proxy_and_ca_validation(self):
        for bad in ("url = https://user:pw@example.com/api", "url = https://example.com/api?x=1",
                    "proxy = https://proxy:3128", "proxy = http://proxy", "proxy = http://proxy:3128/path",
                    "proxy = http://proxy:port", "proxy = http://proxy:3128?x=1", "ca_file = /nonexistent/ca.pem"):
            with self.assertRaises(config.ConfigError, msg=bad):
                config.load(self.write(f"[thor_cloud]\n{bad}\n"), environ=self.env)
        for good in ("proxy = http://proxy:3128", "proxy = http://proxy:3128/", "proxy = http://u:p@proxy:3128"):
            config.load(self.write(f"[thor_cloud]\n{good}\n"), environ=self.env)

    def write_bytes(self, data: bytes):
        path = self.dir / "collector.ini"
        path.write_bytes(data)
        return str(path)

    def test_https_proxy_is_refused_with_a_clear_message(self):
        with self.assertRaises(config.ConfigError) as ctx:
            config.load(self.write("[thor_cloud]\nproxy = https://user:p4ss@proxy:3128\n"), environ=self.env)
        self.assertIn("https:// proxies are not supported: use the proxy's http:// address", str(ctx.exception))
        self.assertNotIn("p4ss", str(ctx.exception))

    def test_errors_never_quote_the_file(self):
        secret = "S3cretPW"
        for text in (f"proxy = http://user:{secret}@proxy.corp:3128\n[thor_cloud]\n",       # before the header
                     f"[thor_cloud]\n= http://user:{secret}@proxy:3128\n",                  # no key
                     f"[thor_cloud]\nurl = https://a.example/api\n{secret}\n",              # a pasted key
                     f"[thor_cloud]\nca_file = /nonexistent\n  proxy = http://user:{secret}@p:3128\n",
                     f"[thor_cloud]\nproxy = http://svc:Xy7[{secret}@proxy:3128\n",          # '[' in the password
                     f"[thor_cloud]\nproxy = http://user:{secret}\uff20x@proxy:3128\n",     # fullwidth '@'
                     f"[thor_cloud]\nurl = https://user:{secret}@thor-cloud.example/api\n"):
            with self.assertRaises(config.ConfigError, msg=text) as ctx:
                config.load(self.write(text), environ=self.env)
            self.assertNotIn(secret, str(ctx.exception), text)

    def test_value_continued_on_an_indented_line_is_an_error(self):
        with self.assertRaises(config.ConfigError):
            config.load(self.write("[thor_cloud]\nurl = https://a.example/api\n  proxy = http://p:3128\n"),
                        environ=self.env)
        example = Path(__file__).resolve().parents[2] / "deploy/collector.ini.example"
        text = example.read_text().replace("; proxy = http://proxy.example.local:3128", " proxy = http://p:3128")
        self.assertEqual(config.load(self.write(text), environ=self.env).proxy, "http://p:3128")

    def test_encoding_bom_default_section_and_bad_urls(self):
        with self.assertRaises(config.ConfigError):
            config.load(self.write_bytes(b"[thor_cloud]\n; Proxy f\xfcr M\xfcnchen\n"), environ=self.env)
        self.assertEqual(config.load(self.write_bytes(b"\xef\xbb\xbf[thor_cloud]\nurl = https://a.example/api\n"),
                                     environ=self.env).url, "https://a.example/api")
        for text in ("[DEFAULT]\nurl = https://a.example/api\n", "[DEFAULT]\npage_size = 10\n[thor_cloud]\n",
                     "[thor_cloud]\nurl = https://a.example:44x/api\n", "[thor_cloud]\nurl = https://a.example:99999/api\n",
                     "[thor_cloud]\nurl = https://a.example/a pi\n", "[thor_cloud]\nurl = https://[a.example/api\n"):
            with self.assertRaises(config.ConfigError, msg=text):
                config.load(self.write(text), environ=self.env)

    def test_ca_file_must_be_a_pem_bundle(self):
        empty = self.dir / "empty.pem"
        empty.write_text("")
        for path in (str(self.dir), str(empty)):
            with self.assertRaises(config.ConfigError, msg=path):
                config.load(self.write(f"[thor_cloud]\nca_file = {path}\n"), environ=self.env)

    def test_api_key_only_from_the_systemd_credential(self):
        path = self.write("[thor_cloud]\n")
        with self.assertRaises(config.ConfigError):
            config.load(path, environ={})
        self.assertEqual(config.load(path, environ={}, need_key=False).api_key, "")
        for bad in ("", "abc\x01def", "kéy"):
            (self.creds / config.CREDENTIAL_NAME).write_text(bad)
            with self.assertRaises(config.ConfigError, msg=repr(bad)):
                config.load(path, environ=self.env)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.state_dir, self.spool_dir = self.dir / "state", self.dir / "spool"
        self.state_dir.mkdir()
        self.spool_dir.mkdir()
        self.spool = self.spool_dir / spool_name(time.time())
        self.spool.touch()
        os.utime(self.spool, (0, 0))                     # old enough to be registered by the agent
        for patcher in (mock.patch.object(config, "STATE_DIR", str(self.state_dir)),
                        mock.patch.object(config, "SPOOL_DIR", str(self.spool_dir))):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.ini = self.dir / "collector.ini"
        self.ini.write_text("[thor_cloud]\nurl = http://127.0.0.1:9/api\nallow_insecure_http = true\n")
        creds = self.dir / "creds"
        creds.mkdir()
        (creds / config.CREDENTIAL_NAME).write_text("k")
        env = mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(creds)})
        env.start()
        self.addCleanup(env.stop)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def main(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("logging.basicConfig"):
            code = cli.main(["--config", str(self.ini), *argv])
        return code, out.getvalue()

    def heartbeats(self):
        lines = self.spool.read_text().splitlines()
        return [json.loads(line.partition("thor-cloud: ")[2])["thor_cloud"]["collector"] for line in lines]

    def test_since_forms(self):
        self.assertEqual(cli.since_epoch("24h", 100000), 100000 - 86400)
        self.assertEqual(cli.since_epoch("7d", 10 ** 9), 10 ** 9 - 7 * 86400)
        self.assertEqual(cli.since_epoch("@946684800", 0), 946684800)
        with self.assertRaises(config.ConfigError):
            cli.since_epoch("86400", 0)                   # ambiguous: seconds or epoch?

    def test_init_writes_the_floor_once(self):
        code, out = self.main("init", "--since", "@946684800")
        self.assertEqual(code, 0, out)
        self.assertEqual(State(str(self.state_dir)).floor, 946684800)
        self.assertEqual(self.main("init", "--since", "24h")[0], 2)            # never twice
        self.assertEqual(State(str(self.state_dir)).floor, 946684800)
        with self.assertRaises(StateError):
            State(str(self.state_dir)).init(0)

    def test_run_before_init_writes_an_error_heartbeat_and_exits_2(self):
        self.assertEqual(self.main("run")[0], 2)
        beat = self.heartbeats()[-1]
        self.assertEqual((beat["event"], beat["status"], beat["reason"]), ("heartbeat", "error", "not_initialized"))

    def test_run_with_a_broken_config_or_state_writes_an_error_heartbeat(self):
        self.ini.write_text("[thor_cloud]\nunknown = 1\n")
        self.assertEqual(self.main("run")[0], 2)
        self.assertEqual(self.heartbeats()[-1]["reason"], "config_error")
        self.ini.write_text("[thor_cloud]\nurl = http://127.0.0.1:9/api\nallow_insecure_http = true\n")
        (self.state_dir / "state.json").write_text("{not json")
        self.assertEqual(self.main("run")[0], 2)
        self.assertEqual(self.heartbeats()[-1]["reason"], "state_error")

    def test_check_that_gets_no_answer_in_time_says_so(self):
        from thor_cloud import api
        self.assertEqual(self.main("init", "--since", "24h")[0], 0)
        with mock.patch.object(api.ThorCloudClient, "check", side_effect=api.StopRun("deadline")), \
                self.assertLogs("thor_cloud", "ERROR") as logs:
            self.assertEqual(self.main("check")[0], 1)
        self.assertIn("did not answer", logs.output[-1])

    def test_run_lock_that_cannot_be_opened_writes_an_error_heartbeat(self):
        (self.state_dir / "collector.lock").mkdir()             # not a file: the lock cannot be opened
        self.assertEqual(self.main("run")[0], 2)
        beat = self.heartbeats()[-1]
        self.assertEqual((beat["status"], beat["reason"]), ("error", "state_error"))

    def test_invalid_arguments(self):
        for argv in (["reingest-scan", "not-a-uuid"], ["--log-level", "LOUD", "status"], ["init"]):
            with self.assertRaises(SystemExit) as ctx, redirect_stdout(io.StringIO()), \
                    mock.patch("sys.stderr", io.StringIO()):
                cli.main(argv)
            self.assertEqual(ctx.exception.code, 2, argv)


if __name__ == "__main__":
    unittest.main()
