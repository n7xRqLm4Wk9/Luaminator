from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

try:
    import bot as bot_module
    from bot import (
        OWNER_ID,
        BlacklistedCheckFailure,
        DmOnlyCheckFailure,
        deliver_obfuscated_file,
        detect_dialect,
        dm_and_blacklist_policy,
        format_duration,
        output_filename,
        parse_obf_arguments,
        parse_user_id,
        service_status,
    )
    from lurith.store import BlacklistEntry
except ImportError:  # Allows core tests to run before optional Discord dependencies are installed.
    bot_module = BlacklistedCheckFailure = DmOnlyCheckFailure = None
    OWNER_ID = deliver_obfuscated_file = detect_dialect = dm_and_blacklist_policy = None
    format_duration = output_filename = parse_obf_arguments = parse_user_id = service_status = BlacklistEntry = None


@unittest.skipIf(parse_obf_arguments is None, "discord.py is not installed")
class BotHelperTests(unittest.TestCase):
    def test_argument_parsing(self) -> None:
        self.assertEqual(
            ("high", "auto", "https://example.com/x.lua"),
            parse_obf_arguments("high https://example.com/x.lua", "normal"),
        )
        self.assertEqual(
            ("very-high", "packed", None),
            parse_obf_arguments("very high packed", "low"),
        )
        self.assertEqual(
            ("high", "classic", "https://example.com/x.lua"),
            parse_obf_arguments("classic https://example.com/x.lua", "high", "auto"),
        )
        with self.assertRaises(ValueError):
            parse_obf_arguments("normal packed", "high", "auto")

    def test_dialect(self) -> None:
        self.assertEqual("luau", detect_dialect("x.luau", "print('x')"))
        self.assertEqual("lua51", detect_dialect("x.lua", "print('x')"))

    def test_duration_format_is_compact(self) -> None:
        self.assertEqual("0s", format_duration(0))
        self.assertEqual("1m 5s", format_duration(65))
        self.assertEqual("1d 2h 3m 4s", format_duration(93_784))

    def test_output_name_is_sanitized_and_always_text(self) -> None:
        self.assertEqual("evil.lurith.txt", output_filename("../../evil.lua", "lua51"))
        self.assertEqual("game.lurith.txt", output_filename("game.luau", "luau"))

    def test_owner_and_user_id_parsing(self) -> None:
        self.assertEqual(1271121429295005776, OWNER_ID)
        self.assertEqual(123456789, parse_user_id("123456789"))
        self.assertEqual(123456789, parse_user_id("<@!123456789>"))
        with self.assertRaises(ValueError):
            parse_user_id("not-a-user")

    def test_service_status_is_branded_and_non_sensitive(self) -> None:
        status = service_status()
        self.assertEqual("Lurith", status["service"])
        self.assertIn("version", status)
        self.assertNotIn("token", status)


@unittest.skipIf(deliver_obfuscated_file is None, "discord.py is not installed")
class DeliveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_guild_result_is_blocked_without_sending_a_file(self) -> None:
        author = SimpleNamespace(send=AsyncMock())
        context = SimpleNamespace(guild=object(), author=author, reply=AsyncMock())
        upload = object()
        delivered = await deliver_obfuscated_file(context, "result", upload, "abc123")
        self.assertFalse(delivered)
        author.send.assert_not_awaited()
        public_reply = context.reply.await_args
        self.assertNotIn("file", public_reply.kwargs)
        self.assertIn("DM-only", public_reply.args[0])

    async def test_dm_command_replies_with_file_in_same_dm(self) -> None:
        author = SimpleNamespace(send=AsyncMock())
        context = SimpleNamespace(guild=None, author=author, reply=AsyncMock())
        upload = object()
        delivered = await deliver_obfuscated_file(context, "result", upload, "abc123")
        self.assertTrue(delivered)
        author.send.assert_not_awaited()
        context.reply.assert_awaited_once_with("result", file=upload, mention_author=False)


@unittest.skipIf(dm_and_blacklist_policy is None, "discord.py is not installed")
class AccessPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_guild_commands_are_rejected(self) -> None:
        context = SimpleNamespace(guild=object(), author=SimpleNamespace(id=123))
        with self.assertRaises(DmOnlyCheckFailure):
            await dm_and_blacklist_policy(context)

    async def test_owner_bypasses_blacklist(self) -> None:
        fake_store = SimpleNamespace(get=lambda _: BlacklistEntry(OWNER_ID, "test", 1, 1.0))
        context = SimpleNamespace(guild=None, author=SimpleNamespace(id=OWNER_ID))
        with patch.object(bot_module, "blacklist_store", fake_store):
            self.assertTrue(await dm_and_blacklist_policy(context))

    async def test_blacklisted_dm_user_is_rejected(self) -> None:
        entry = BlacklistEntry(123, "abuse", OWNER_ID, 1.0)
        fake_store = SimpleNamespace(get=lambda _: entry)
        context = SimpleNamespace(guild=None, author=SimpleNamespace(id=123))
        with (
            patch.object(bot_module, "blacklist_store", fake_store),
            self.assertRaises(BlacklistedCheckFailure),
        ):
            await dm_and_blacklist_policy(context)


if __name__ == "__main__":
    unittest.main()
