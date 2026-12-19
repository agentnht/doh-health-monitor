#!/usr/bin/env python3
"""Black-box integration tests for the real Telegram bot binary.

The bot talks only to an in-process fake Telegram HTTP API and a temporary
Unix-domain management broker. No real token, network service, root access,
or host systemd state is used.
"""
from __future__ import annotations

import http.server
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import unittest

TOKEN = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"
ALLOWED_USER = 424242
UPDATES = [
    {"update_id": 1, "message": {"from": {"id": 999}, "chat": {"id": 999, "type": "private"}, "text": "/status"}},
    {"update_id": 2, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": -100, "type": "group"}, "text": "/status"}},
    {"update_id": 3, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/status"}},
    {"update_id": 4, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/plugin_start"}},
    {"update_id": 5, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/plugin_stop"}},
    {"update_id": 6, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/confirm_plugin_stop"}},
    {"update_id": 7, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/plugin_restart"}},
    {"update_id": 8, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/confirm_plugin_restart"}},
    {"update_id": 9, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/settings"}},
    {"update_id": 10, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/smart_hosts_on"}},
    {"update_id": 11, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/smart_hosts_off"}},
    {"update_id": 12, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/confirm_smart_hosts_off"}},
    {"update_id": 13, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "text": "/not_a_command"}},
    {"update_id": 14, "message": {"from": {"id": ALLOWED_USER}, "chat": {"id": ALLOWED_USER, "type": "private"}, "date": 1, "text": "/plugin_restart"}},
]
EXPECTED_BROKER_COMMANDS = [
    "plugin.status", "plugin.start", "settings.status",
    "settings.smart_hosts.enable", "plugin.stop", "plugin.restart",
    "settings.smart_hosts.disable",
]


class FakeTelegramHandler(http.server.BaseHTTPRequestHandler):
    updates_sent = False
    replay_updates = False
    replies: list[dict] = []
    poll_offsets: list[int | None] = []
    lock = threading.Lock()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        if self.path == f"/bot{TOKEN}/getUpdates":
            handler = type(self)
            with handler.lock:
                handler.poll_offsets.append(payload.get("offset"))
                if not handler.updates_sent or handler.replay_updates:
                    result = UPDATES
                    handler.updates_sent = True
                    handler.replay_updates = False
                else:
                    result = []
        elif self.path == f"/bot{TOKEN}/sendMessage":
            handler = type(self)
            with handler.lock:
                handler.replies.append(payload)
                reply_count = len(handler.replies)
            result = {"message_id": reply_count}
        else:
            self.send_error(404)
            return
        body = json.dumps({"ok": True, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class BotBlackBoxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        binary = os.environ.get("DOH_TELEGRAM_BOT_TEST_BINARY")
        if not binary:
            raise RuntimeError("DOH_TELEGRAM_BOT_TEST_BINARY is required")
        cls.binary = pathlib.Path(binary).resolve()
        if not cls.binary.is_file() or not os.access(cls.binary, os.X_OK):
            raise RuntimeError(f"bot test binary is not executable: {cls.binary}")

    def setUp(self):
        FakeTelegramHandler.updates_sent = False
        FakeTelegramHandler.replay_updates = False
        FakeTelegramHandler.replies = []
        FakeTelegramHandler.poll_offsets = []
        self.temp = tempfile.TemporaryDirectory(prefix="doh-telegram-integration-")
        self.root = pathlib.Path(self.temp.name)
        self.socket_path = self.root / "management.sock"
        self.config_path = self.root / "bot.env"
        self.config_path.write_text(
            f"DOH_TELEGRAM_BOT_TOKEN={TOKEN}\n"
            f"DOH_TELEGRAM_ALLOWED_USER_IDS={ALLOWED_USER}\n",
            encoding="utf-8",
        )
        self.config_path.chmod(0o640)
        self.broker_commands = []
        self.broker_stop = threading.Event()
        self.broker_thread = threading.Thread(target=self._serve_broker, daemon=True)
        self.broker_thread.start()
        deadline = time.monotonic() + 3
        while not self.socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        if not self.socket_path.exists():
            raise RuntimeError("fake management broker did not create its Unix socket")

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeTelegramHandler)
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()

        env = os.environ.copy()
        env["DOH_TELEGRAM_BOT_CONFIG"] = str(self.config_path)
        env["DOH_MANAGEMENT_SOCKET"] = str(self.socket_path)
        self.bot_env = env
        self.state_path = self.root / "update-offset"
        env["DOH_TELEGRAM_BOT_STATE_FILE"] = str(self.state_path)
        env["DOH_TELEGRAM_TEST_API_BASE_URL"] = f"http://127.0.0.1:{self.http.server_address[1]}"
        self.process = subprocess.Popen(
            [str(self.binary)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )

    def tearDown(self):
        if hasattr(self, "process") and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        if hasattr(self, "http"):
            self.http.shutdown()
            self.http.server_close()
        if hasattr(self, "broker_stop"):
            self.broker_stop.set()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wake:
                    wake.connect(str(self.socket_path))
            except OSError:
                pass
        if hasattr(self, "broker_thread"):
            self.broker_thread.join(timeout=2)
        if hasattr(self, "http_thread"):
            self.http_thread.join(timeout=2)
        if hasattr(self, "temp"):
            self.temp.cleanup()

    def _wait_for(self, predicate, timeout=12):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            if self.process.poll() is not None:
                return False
            time.sleep(0.05)
        return predicate()

    def _process_error(self):
        if self.process.poll() is None:
            return "bot process is still running but expected Telegram replies did not arrive"
        _stdout, stderr = self.process.communicate(timeout=1)
        return f"bot exited with {self.process.returncode}: {stderr}"

    def _serve_broker(self):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.socket_path))
        server.listen(8)
        server.settimeout(0.2)
        try:
            while not self.broker_stop.is_set():
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    continue
                with connection:
                    data = bytearray()
                    while b"\n" not in data and len(data) < 8192:
                        chunk = connection.recv(4096)
                        if not chunk:
                            break
                        data.extend(chunk)
                    if self.broker_stop.is_set():
                        continue
                    request = json.loads(bytes(data).split(b"\n", 1)[0])
                    self.broker_commands.append(request)
                    command = request["command"]
                    result = {"state": "running"}
                    if command == "settings.status":
                        result = {
                            "smart_hosts_enabled": True,
                            "dns_subsystem": "active",
                            "runtime_status_available": True,
                            "smartdns_endpoint_health": "healthy",
                            "smartdns_active": True,
                            "src_updater_state": "healthy",
                            "smartdns_prewarmer_state": "ready",
                            "quad_doh_available": True,
                            "quad_doh_hostname": "dns.quad9.net",
                        }
                    response = {
                        "ok": True,
                        "request_id": request["request_id"],
                        "result": result,
                    }
                    connection.sendall(json.dumps(response).encode() + b"\n")
        finally:
            server.close()

    def test_real_bot_authorization_command_mapping_and_replies(self):
        self.assertTrue(self._wait_for(lambda: len(FakeTelegramHandler.replies) >= 11), self._process_error())
        self.assertTrue(
            self._wait_for(lambda: any(offset is not None and offset >= 15
                                       for offset in FakeTelegramHandler.poll_offsets)),
            "bot did not acknowledge the processed update batch",
        )
        self.assertEqual(
            [request["command"] for request in self.broker_commands],
            EXPECTED_BROKER_COMMANDS,
        )
        self.assertTrue(all(request["version"] == 1 for request in self.broker_commands))
        self.assertEqual(
            [request["request_id"] for request in self.broker_commands],
            [f"tg-{update_id}" for update_id in (3, 4, 6, 8, 9, 10, 12)],
        )
        replies = FakeTelegramHandler.replies
        self.assertEqual(len(replies), 11)
        self.assertTrue(all(reply["chat_id"] == ALLOWED_USER for reply in replies))
        texts = [reply["text"] for reply in replies]
        self.assertIn("Состояние плагина: running", texts)
        self.assertIn("Команда запуска плагина выполнена.", texts)
        self.assertIn("Подтвердите остановку плагина командой /confirm_plugin_stop.", texts)
        self.assertIn("Подтвердите перезапуск плагина командой /confirm_plugin_restart.", texts)
        self.assertIn("Подтвердите отключение Smart Hosts командой /confirm_smart_hosts_off.", texts)
        self.assertIn(
            "Основная DNS-подсистема SmartDNS/ActiveDoH: активна\n"
            "SmartDNS endpoint: healthy (адрес опубликован)\n"
            "SRC updater: healthy\n"
            "SmartDNS Prewarmer: ready\n"
            "Quad DoH: доступен (dns.quad9.net)\n"
            "Smart Hosts: включён",
            texts,
        )
        self.assertIn("Неизвестная команда. Отправьте /help.", texts)
        self.assertGreaterEqual(
            max(offset for offset in FakeTelegramHandler.poll_offsets if offset is not None),
            15,
        )
        self.assertEqual(self.state_path.read_text(encoding="utf-8").strip(), "15")

        # Restart the real bot and force Telegram to redeliver the old batch.
        # The durable offset must prevent every broker side effect from running again.
        self.process.terminate()
        self.process.wait(timeout=3)
        previous_poll_count = len(FakeTelegramHandler.poll_offsets)
        previous_reply_count = len(FakeTelegramHandler.replies)
        previous_command_count = len(self.broker_commands)
        FakeTelegramHandler.replay_updates = True
        self.process = subprocess.Popen(
            [str(self.binary)],
            env=self.bot_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertTrue(
            self._wait_for(lambda: len(FakeTelegramHandler.poll_offsets) > previous_poll_count),
            self._process_error(),
        )
        time.sleep(0.25)
        self.assertEqual(len(FakeTelegramHandler.replies), previous_reply_count)
        self.assertEqual(len(self.broker_commands), previous_command_count)


