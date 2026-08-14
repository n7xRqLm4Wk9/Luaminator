from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import logging
import os
import re
import secrets
import shlex
import time
from datetime import UTC, datetime
from pathlib import Path

import discord
from aiohttp import web
from discord.ext import commands

from lurith import CONFIGS, VM_FAMILIES, __version__, get_config, get_vm_family
from lurith.isolation import run_isolated_obfuscation
from lurith.lexer import LexError
from lurith.safe_fetch import FetchError, fetch_source
from lurith.store import (
    BlacklistEntry,
    BlacklistStore,
    PersistentCooldownStore,
    UsageStatsStore,
    UserConfigStore,
)
from lurith.syntax import ParserUnavailableError, verify_parser_readiness

MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_INPUT_MIB = MAX_INPUT_BYTES // (1024 * 1024)
MAX_OUTPUT_BYTES = 7_500_000
DEFAULT_CONFIG = os.getenv("DEFAULT_CONFIG", "normal")
DEFAULT_VM_FAMILY = os.getenv("DEFAULT_VM_FAMILY", "auto")
DISCORD_PUBLIC_KEY = os.getenv("DISCORD_PUBLIC_KEY", "")
OWNER_ID = int(os.getenv("BOT_OWNER_ID", "1271121429295005776"))
CONFIG_STORE_PATH = os.getenv("CONFIG_STORE_PATH", "data/user_configs.json")
VM_FAMILY_STORE_PATH = os.getenv("VM_FAMILY_STORE_PATH", "data/user_vm_families.json")
COOLDOWN_STORE_PATH = os.getenv("COOLDOWN_STORE_PATH", "data/cooldowns.json")
BLACKLIST_STORE_PATH = os.getenv("BLACKLIST_STORE_PATH", "data/blacklist.json")
USAGE_STATS_PATH = os.getenv("USAGE_STATS_PATH", "data/usage_stats.json")
MAX_CONCURRENT_JOBS = max(1, min(int(os.getenv("MAX_CONCURRENT_JOBS", "2")), 8))
JOB_TIMEOUT_SECONDS = max(5.0, min(float(os.getenv("JOB_TIMEOUT_SECONDS", "60")), 120.0))
JOB_MEMORY_MB = max(128, min(int(os.getenv("JOB_MEMORY_MB", "512")), 4096))
ENVIRONMENT_ASSERTIONS = os.getenv("LURITH_ENVIRONMENT_ASSERTIONS", "off").strip().lower()
ALLOWED_EXTENSIONS = {".lua", ".luau", ".txt"}
URL_RE = re.compile(r"^https?://", re.IGNORECASE)
STARTED_AT = time.monotonic()
logger = logging.getLogger("lurith")
active_jobs = 0

intents = discord.Intents.default()
intents.message_content = True
bot = commands.Bot(
    command_prefix=".",
    intents=intents,
    help_command=None,
    case_insensitive=True,
    allowed_mentions=discord.AllowedMentions.none(),
)
config_store = UserConfigStore(CONFIG_STORE_PATH)
vm_family_store = UserConfigStore(VM_FAMILY_STORE_PATH, allowed_values=VM_FAMILIES)
cooldown_store = PersistentCooldownStore(COOLDOWN_STORE_PATH, window_seconds=10.0)
blacklist_store = BlacklistStore(BLACKLIST_STORE_PATH)
usage_store = UsageStatsStore(USAGE_STATS_PATH)
obfuscation_slots = asyncio.Semaphore(MAX_CONCURRENT_JOBS)


class DmOnlyCheckFailure(commands.CheckFailure):
    pass


class BlacklistedCheckFailure(commands.CheckFailure):
    def __init__(self, entry: BlacklistEntry) -> None:
        super().__init__(entry.reason)
        self.entry = entry


def owner_only():
    async def predicate(ctx: commands.Context) -> bool:
        if ctx.author.id != OWNER_ID:
            raise commands.NotOwner("This command is restricted to the configured bot owner.")
        return True

    return commands.check(predicate)


def parse_user_id(value: str) -> int:
    cleaned = value.strip()
    mention = re.fullmatch(r"<@!?(\d+)>", cleaned)
    if mention:
        cleaned = mention.group(1)
    if not cleaned.isdigit() or int(cleaned) <= 0:
        raise ValueError("Provide a positive Discord user ID or user mention.")
    return int(cleaned)


@bot.check
async def dm_and_blacklist_policy(ctx: commands.Context) -> bool:
    if ctx.guild is not None:
        raise DmOnlyCheckFailure("Lurith commands are available only in direct messages.")
    if ctx.author.id != OWNER_ID:
        entry = blacklist_store.get(ctx.author.id)
        if entry is not None:
            raise BlacklistedCheckFailure(entry)
    return True


def format_bytes(value: int) -> str:
    size = float(max(0, value))
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GiB"


def format_duration(seconds: int) -> str:
    remaining = max(0, int(seconds))
    days, remaining = divmod(remaining, 86_400)
    hours, remaining = divmod(remaining, 3_600)
    minutes, seconds = divmod(remaining, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    if minutes or hours or days:
        parts.append(f"{minutes}m")
    parts.append(f"{seconds}s")
    return " ".join(parts)


async def user_label(user_id: int) -> str:
    try:
        user = await bot.fetch_user(user_id)
    except discord.HTTPException:
        return str(user_id)
    return f"{user} (`{user.id}`)"


def clean_filename(filename: str) -> str:
    name = Path(filename).name
    safe = "".join(char for char in name if char.isalnum() or char in {".", "_", "-"})
    return safe[:100] or "source.lua"


def output_filename(filename: str, dialect: str) -> str:
    del dialect  # Dialect is reported in metadata; Discord artifacts are always plain text.
    source = Path(clean_filename(filename))
    return f"{source.stem or 'source'}.lurith.txt"


def detect_dialect(filename: str, source: str) -> str:
    if filename.lower().endswith(".luau"):
        return "luau"
    leading = source.lstrip()[:1000]
    if leading.startswith(("--!strict", "--!nonstrict", "--!nocheck")):
        return "luau"
    # Conservative hints that do not occur in stock Lua 5.1.
    if re.search(r"\b(export\s+type|type\s+\w+\s*=|continue\b)", source):
        return "luau"
    return "lua51"


def parse_obf_arguments(
    argument: str,
    selected: str,
    selected_vm_family: str = "auto",
) -> tuple[str, str, str | None]:
    try:
        pieces = shlex.split(argument)
    except ValueError as exc:
        raise ValueError(f"Could not parse arguments: {exc}") from exc
    config = selected
    vm_family = selected_vm_family
    if pieces:
        normalized = pieces[0].lower().replace("_", "-")
        if normalized in CONFIGS:
            config = normalized
            pieces.pop(0)
        elif len(pieces) >= 2 and f"{pieces[0].lower()}-{pieces[1].lower()}" == "very-high":
            config = "very-high"
            pieces = pieces[2:]
    if pieces:
        normalized_family = pieces[0].lower().replace("_", "-")
        if normalized_family in VM_FAMILIES:
            vm_family = normalized_family
            pieces.pop(0)
    family_spec = get_vm_family(vm_family)
    family_spec.validate_level(get_config(config).vm_polymorphism_level, config)
    url = pieces[0] if pieces else None
    if len(pieces) > 1:
        raise ValueError("Use one optional level, one optional VM family, and one raw URL.")
    if url and not URL_RE.match(url.strip("<>")):
        raise ValueError("The argument must be a VM family or a raw http:// or https:// URL.")
    return config, vm_family, url


def service_status() -> dict[str, str | int]:
    return {
        "service": "Lurith",
        "version": __version__,
        "status": "ok",
        "discord": "ready" if bot.is_ready() else "starting",
        "uptime_seconds": int(time.monotonic() - STARTED_AT),
        "active_jobs": active_jobs,
        "job_capacity": MAX_CONCURRENT_JOBS,
        "max_input_mib": MAX_INPUT_MIB,
    }


async def health_handler(_: web.Request) -> web.Response:
    return web.json_response(service_status())


async def readiness_handler(_: web.Request) -> web.Response:
    return web.json_response(service_status(), status=200 if bot.is_ready() else 503)


async def deliver_obfuscated_file(
    ctx: commands.Context,
    message: str,
    upload: discord.File,
    job_id: str,
) -> bool:
    """Deliver output privately; never fall back to posting protected source in a guild channel."""
    if ctx.guild is not None:
        logger.warning("job=%s event=guild_delivery_blocked", job_id)
        await ctx.reply("❌ Lurith is DM-only. Send the command directly to the bot.", mention_author=False)
        return False
    await ctx.reply(message, file=upload, mention_author=False)
    return True


async def start_health_server() -> web.AppRunner | None:
    """Start HTTP liveness/readiness endpoints when the hosting platform provides PORT."""
    port_value = os.getenv("PORT")
    if not port_value:
        return None
    try:
        port = int(port_value)
    except ValueError as exc:
        raise RuntimeError("PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError("PORT must be between 1 and 65535")

    application = web.Application()
    application.router.add_get("/", health_handler)
    application.router.add_get("/healthz", health_handler)
    application.router.add_get("/readyz", readiness_handler)
    runner = web.AppRunner(application, access_log=None)
    await runner.setup()
    await web.TCPSite(runner, host="0.0.0.0", port=port).start()
    logger.info("Health server listening on 0.0.0.0:%d", port)
    return runner


@bot.event
async def on_ready() -> None:
    assert bot.user is not None
    await bot.change_presence(activity=discord.Game(name=".help • Lua 5.1/Luau"))
    logger.info("Logged in as %s (%s)", bot.user, bot.user.id)


@bot.command(name="help", aliases=("commands",))
async def help_command(ctx: commands.Context) -> None:
    current_config = config_store.get(ctx.author.id, DEFAULT_CONFIG)
    current_family = vm_family_store.get(ctx.author.id, DEFAULT_VM_FAMILY)
    embed = discord.Embed(
        title=f"Lurith {__version__}",
        description=(
            "Obfuscate Lua 5.1 and Roblox Luau without executing uploaded code. "
            "Commands work only in this DM."
        ),
        color=0x5865F2,
    )
    embed.add_field(
        name="Quick start",
        value=(
            "Attach one `.lua`, `.luau`, or `.txt` file, then send `.obf`.\n"
            "Override settings: `.obf high staged`\n"
            "Raw URL: `.obf high auto https://example.com/script.lua`"
        ),
        inline=False,
    )
    embed.add_field(
        name="Your settings",
        value=f"Protection: **{current_config}**\nVM family: **{current_family}**",
        inline=True,
    )
    embed.add_field(
        name="Change settings",
        value="`.cfg [level|reset]`\n`.vmcfg [family|reset]`",
        inline=True,
    )
    embed.add_field(
        name="Utility",
        value="`.status` service health\n`.ping` gateway latency\n`.whoami` your Discord ID",
        inline=False,
    )
    if ctx.author.id == OWNER_ID:
        embed.add_field(name="Owner", value="Use `.owner` for moderation and operations commands.", inline=False)
    embed.set_footer(
        text=f"Max input {MAX_INPUT_MIB} MiB • 10s cooldown • Output is always <name>.lurith.txt"
    )
    await ctx.reply(embed=embed, mention_author=False)


@bot.command(name="status", aliases=("health",))
async def status_command(ctx: commands.Context) -> None:
    status = service_status()
    embed = discord.Embed(title=f"Lurith {__version__}", color=0x57F287)
    embed.add_field(name="Discord", value=str(status["discord"]), inline=True)
    embed.add_field(name="Gateway latency", value=f"{bot.latency * 1000:.0f} ms", inline=True)
    embed.add_field(name="Uptime", value=format_duration(int(status["uptime_seconds"])), inline=True)
    embed.add_field(
        name="Workers",
        value=f"{status['active_jobs']}/{status['job_capacity']} active",
        inline=True,
    )
    embed.add_field(name="Job timeout", value=f"{JOB_TIMEOUT_SECONDS:g} seconds", inline=True)
    embed.add_field(name="Input limit", value=f"{status['max_input_mib']} MiB", inline=True)
    await ctx.reply(embed=embed, mention_author=False)


@bot.command(name="ping")
async def ping_command(ctx: commands.Context) -> None:
    await ctx.reply(f"🏓 **{bot.latency * 1000:.0f} ms** · Lurith **{__version__}**", mention_author=False)


@bot.command(name="whoami")
async def whoami_command(ctx: commands.Context) -> None:
    owner_suffix = " · **owner**" if ctx.author.id == OWNER_ID else ""
    await ctx.reply(f"Your Discord user ID is `{ctx.author.id}`{owner_suffix}.", mention_author=False)


@bot.command(name="owner", aliases=("ownerhelp", "admin"))
@owner_only()
async def owner_command(ctx: commands.Context) -> None:
    embed = discord.Embed(title="Lurith owner panel", color=0xFEE75C)
    embed.description = f"Configured owner: `{OWNER_ID}`"
    embed.add_field(
        name="Access",
        value=("`.blacklist <user> [reason]`\n`.unblacklist <user>`\n`.blacklists`\n`.userinfo <user>`"),
        inline=False,
    )
    embed.add_field(
        name="User controls",
        value=("`.setusercfg <user> <level>`\n`.setuservm <user> <family>`\n`.resetcooldown <user>`"),
        inline=False,
    )
    embed.add_field(
        name="Operations",
        value="`.ownerstats`\n`.clearstats confirm`\n`.status`",
        inline=False,
    )
    await ctx.reply(embed=embed, mention_author=False)


@bot.command(name="blacklist")
@owner_only()
async def blacklist_command(ctx: commands.Context, user: str, *, reason: str = "No reason supplied") -> None:
    try:
        user_id = parse_user_id(user)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}", mention_author=False)
        return
    if user_id == OWNER_ID:
        await ctx.reply("❌ The configured owner cannot be blacklisted.", mention_author=False)
        return
    if bot.user is not None and user_id == bot.user.id:
        await ctx.reply("❌ The bot cannot blacklist itself.", mention_author=False)
        return
    entry = await asyncio.to_thread(blacklist_store.add, user_id, reason, ctx.author.id)
    label = await user_label(user_id)
    await ctx.reply(f"✅ Blacklisted {label}.\nReason: {entry.reason}", mention_author=False)


@bot.command(name="unblacklist")
@owner_only()
async def unblacklist_command(ctx: commands.Context, user: str) -> None:
    try:
        user_id = parse_user_id(user)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}", mention_author=False)
        return
    removed = await asyncio.to_thread(blacklist_store.remove, user_id)
    await ctx.reply(
        f"{'✅ Removed' if removed else 'ℹ️ No blacklist entry for'} `{user_id}`.",
        mention_author=False,
    )


@bot.command(name="blacklists", aliases=("blacklistlist",))
@owner_only()
async def blacklists_command(ctx: commands.Context) -> None:
    entries = blacklist_store.entries()
    if not entries:
        await ctx.reply("The blacklist is empty.", mention_author=False)
        return
    lines = [
        f"{entry.user_id}\t{datetime.fromtimestamp(entry.added_at, UTC).isoformat()}\t{entry.reason}"
        for entry in entries
    ]
    preview = "\n".join(f"`{entry.user_id}` — {entry.reason}" for entry in entries[:10])
    upload = discord.File(
        io.BytesIO(("user_id\tadded_at\treason\n" + "\n".join(lines)).encode()),
        filename="blacklist.txt",
    )
    await ctx.reply(
        f"**{len(entries)} blacklisted user(s)**\n{preview}",
        file=upload,
        mention_author=False,
    )


@bot.command(name="userinfo")
@owner_only()
async def userinfo_command(ctx: commands.Context, user: str) -> None:
    try:
        user_id = parse_user_id(user)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}", mention_author=False)
        return
    entry = blacklist_store.get(user_id)
    config = config_store.get(user_id, DEFAULT_CONFIG)
    vm_family = vm_family_store.get(user_id, DEFAULT_VM_FAMILY)
    remaining = cooldown_store.remaining(user_id)
    label = await user_label(user_id)
    embed = discord.Embed(title="Lurith user lookup", description=label, color=0x5865F2)
    embed.add_field(name="Config", value=config, inline=True)
    embed.add_field(name="VM family", value=vm_family, inline=True)
    embed.add_field(name="Cooldown", value=f"{remaining:.1f}s", inline=True)
    embed.add_field(name="Owner", value="yes" if user_id == OWNER_ID else "no", inline=True)
    embed.add_field(
        name="Blacklist",
        value=entry.reason if entry is not None else "not blacklisted",
        inline=False,
    )
    await ctx.reply(embed=embed, mention_author=False)


@bot.command(name="setusercfg")
@owner_only()
async def setusercfg_command(ctx: commands.Context, user: str, *, level: str) -> None:
    try:
        user_id = parse_user_id(user)
        config = get_config(level)
        current_family = vm_family_store.get(user_id, DEFAULT_VM_FAMILY)
        get_vm_family(current_family).validate_level(config.vm_polymorphism_level, config.name)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}", mention_author=False)
        return
    await asyncio.to_thread(config_store.set, user_id, config.name)
    await ctx.reply(f"✅ Set `{user_id}` to **{config.name}**.", mention_author=False)


@bot.command(name="setuservm")
@owner_only()
async def setuservm_command(ctx: commands.Context, user: str, *, family: str) -> None:
    try:
        user_id = parse_user_id(user)
        spec = get_vm_family(family)
        config_name = config_store.get(user_id, DEFAULT_CONFIG)
        spec.validate_level(get_config(config_name).vm_polymorphism_level, config_name)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}", mention_author=False)
        return
    await asyncio.to_thread(vm_family_store.set, user_id, spec.name)
    await ctx.reply(f"✅ Set `{user_id}` VM family to **{spec.name}**.", mention_author=False)


@bot.command(name="resetcooldown")
@owner_only()
async def resetcooldown_command(ctx: commands.Context, user: str) -> None:
    try:
        user_id = parse_user_id(user)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}", mention_author=False)
        return
    removed = await asyncio.to_thread(cooldown_store.delete, user_id)
    await ctx.reply(
        f"{'✅ Reset' if removed else 'ℹ️ No active cooldown for'} `{user_id}`.",
        mention_author=False,
    )


@bot.command(name="ownerstats")
@owner_only()
async def ownerstats_command(ctx: commands.Context) -> None:
    stats = usage_store.snapshot()
    embed = discord.Embed(title="Lurith usage stats", color=0x57F287)
    embed.add_field(name="Successful jobs", value=f"{stats['successful_jobs']:,}", inline=True)
    embed.add_field(name="Rejected jobs", value=f"{stats['rejected_jobs']:,}", inline=True)
    embed.add_field(name="Input processed", value=format_bytes(stats["input_bytes"]), inline=True)
    embed.add_field(name="Output produced", value=format_bytes(stats["output_bytes"]), inline=True)
    embed.add_field(name="Blacklisted users", value=f"{len(blacklist_store):,}", inline=True)
    embed.add_field(name="Saved configs", value=f"{len(config_store):,}", inline=True)
    embed.add_field(name="Saved VM families", value=f"{len(vm_family_store):,}", inline=True)
    await ctx.reply(embed=embed, mention_author=False)


@bot.command(name="clearstats")
@owner_only()
async def clearstats_command(ctx: commands.Context, confirmation: str = "") -> None:
    if confirmation.lower() != "confirm":
        await ctx.reply("Run `.clearstats confirm` to reset aggregate usage counters.", mention_author=False)
        return
    await asyncio.to_thread(usage_store.reset)
    await ctx.reply("✅ Aggregate usage counters were reset.", mention_author=False)


@bot.command(name="cfg", aliases=("config",))
async def cfg_command(ctx: commands.Context, *, level: str | None = None) -> None:
    if level is None:
        current = config_store.get(ctx.author.id, DEFAULT_CONFIG)
        embed = discord.Embed(
            title="Obfuscation configs",
            description=f"Your current config is **{current}**. Select one with `.cfg <name>`.",
            color=0x57F287,
        )
        for config in CONFIGS.values():
            suffix = "  ← selected" if config.name == current else ""
            embed.add_field(name=config.name + suffix, value=config.description, inline=False)
        await ctx.reply(embed=embed, mention_author=False)
        return

    if level.strip().lower() == "reset":
        try:
            current_family = vm_family_store.get(ctx.author.id, DEFAULT_VM_FAMILY)
            get_vm_family(current_family).validate_level(
                get_config(DEFAULT_CONFIG).vm_polymorphism_level,
                DEFAULT_CONFIG,
            )
        except ValueError as exc:
            await ctx.reply(f"❌ {exc} Use `.vmcfg auto` before resetting the level.", mention_author=False)
            return
        await asyncio.to_thread(config_store.delete, ctx.author.id)
        await ctx.reply(f"✅ Your config was reset to **{DEFAULT_CONFIG}**.", mention_author=False)
        return

    try:
        config = get_config(level)
        current_family = vm_family_store.get(ctx.author.id, DEFAULT_VM_FAMILY)
        get_vm_family(current_family).validate_level(config.vm_polymorphism_level, config.name)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc} Use `.vmcfg auto` before selecting this level.", mention_author=False)
        return
    await asyncio.to_thread(config_store.set, ctx.author.id, config.name)
    await ctx.reply(f"✅ Your config is now **{config.name}** — {config.description}", mention_author=False)


@bot.command(name="vmcfg", aliases=("vm",))
async def vmcfg_command(ctx: commands.Context, *, family: str | None = None) -> None:
    if family is None:
        current = vm_family_store.get(ctx.author.id, DEFAULT_VM_FAMILY)
        config_name = config_store.get(ctx.author.id, DEFAULT_CONFIG)
        embed = discord.Embed(
            title="VM profile families",
            description=(
                f"Current family: **{current}** with config **{config_name}**. "
                "Families select existing dispatcher/packing/integrity structures."
            ),
            color=0x57F287,
        )
        for spec in VM_FAMILIES.values():
            suffix = "  ← selected" if spec.name == current else ""
            requirement = (
                "high+"
                if spec.minimum_polymorphism_level >= 3
                else "normal+"
                if spec.minimum_polymorphism_level
                else "any"
            )
            embed.add_field(
                name=spec.name + suffix,
                value=f"{spec.description} Requirement: {requirement}.",
                inline=False,
            )
        await ctx.reply(embed=embed, mention_author=False)
        return

    if family.strip().lower() == "reset":
        await asyncio.to_thread(vm_family_store.delete, ctx.author.id)
        await ctx.reply(f"✅ Your VM family was reset to **{DEFAULT_VM_FAMILY}**.", mention_author=False)
        return

    try:
        spec = get_vm_family(family)
        config_name = config_store.get(ctx.author.id, DEFAULT_CONFIG)
        spec.validate_level(get_config(config_name).vm_polymorphism_level, config_name)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}", mention_author=False)
        return
    await asyncio.to_thread(vm_family_store.set, ctx.author.id, spec.name)
    await ctx.reply(f"✅ Your VM family is now **{spec.name}** — {spec.description}", mention_author=False)


@bot.command(name="obf", aliases=("obfuscate",))
async def obfuscate_command(ctx: commands.Context, *, argument: str = "") -> None:
    global active_jobs

    job_id = "unassigned"
    selected = config_store.get(ctx.author.id, DEFAULT_CONFIG)
    selected_vm_family = vm_family_store.get(ctx.author.id, DEFAULT_VM_FAMILY)
    try:
        config_name, vm_family, url = parse_obf_arguments(argument, selected, selected_vm_family)
    except ValueError as exc:
        await ctx.reply(f"❌ {exc}\nUse `.help` for examples.", mention_author=False)
        return

    attachments = ctx.message.attachments
    if len(attachments) > 1 or (attachments and url):
        await ctx.reply("❌ Send exactly one attachment **or** one raw URL—not both.", mention_author=False)
        return
    if not attachments and not url:
        await ctx.reply(
            "❌ Attach one `.lua`, `.luau`, or `.txt` file, or provide a raw URL.\n"
            "Example: `.obf high staged` with a file attached.",
            mention_author=False,
        )
        return
    if attachments:
        attachment = attachments[0]
        filename = clean_filename(attachment.filename)
        if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
            await ctx.reply("❌ Attachment must end in `.lua`, `.luau`, or `.txt`.", mention_author=False)
            return
        if attachment.size > MAX_INPUT_BYTES:
            await ctx.reply(f"❌ Source is larger than the {MAX_INPUT_MIB} MiB input limit.", mention_author=False)
            return

    remaining = await asyncio.to_thread(cooldown_store.try_acquire, ctx.author.id)
    if remaining > 0:
        await ctx.reply(f"⏳ Try again in **{remaining:.1f}s**.", mention_author=False)
        return

    async with ctx.typing():
        try:
            if attachments:
                attachment = attachments[0]
                filename = clean_filename(attachment.filename)
                data = await attachment.read()
                if len(data) > MAX_INPUT_BYTES:
                    raise ValueError(f"Source is larger than the {MAX_INPUT_MIB} MiB input limit.")
            else:
                downloaded = await fetch_source(url or "", max_bytes=MAX_INPUT_BYTES)
                filename = clean_filename(downloaded.filename)
                data = downloaded.data

            if b"\x00" in data:
                raise ValueError("The upload contains NUL bytes and does not look like Lua source.")
            try:
                source = data.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise ValueError("Source must be UTF-8 text.") from exc
            if not source.strip():
                raise ValueError("Source file is empty.")

            dialect = detect_dialect(filename, source)
            job_id = secrets.token_hex(4)
            started = time.perf_counter()
            logger.info(
                "job=%s event=accepted config=%s vm_family=%s dialect=%s input_bytes=%d",
                job_id,
                config_name,
                vm_family,
                dialect,
                len(data),
            )
            try:
                await asyncio.wait_for(obfuscation_slots.acquire(), timeout=0.25)
            except TimeoutError as exc:
                raise ValueError("The worker pool is busy. Please try again shortly.") from exc
            active_jobs += 1
            try:
                result = await asyncio.to_thread(
                    run_isolated_obfuscation,
                    source,
                    config_name,
                    dialect,
                    timeout_seconds=JOB_TIMEOUT_SECONDS,
                    memory_mb=JOB_MEMORY_MB,
                    environment_assertions=ENVIRONMENT_ASSERTIONS,
                    vm_family=vm_family,
                )
            finally:
                active_jobs -= 1
                obfuscation_slots.release()
            logger.info(
                "job=%s event=completed duration_ms=%.1f output_bytes=%d",
                job_id,
                (time.perf_counter() - started) * 1000,
                result.output_bytes,
            )
            encoded = result.source.encode("utf-8")
            if len(encoded) > MAX_OUTPUT_BYTES:
                raise ValueError(
                    "Obfuscated output is too large for a reliable Discord upload. "
                    "Try `normal`/`low` or use a smaller source file."
                )

            upload = discord.File(io.BytesIO(encoded), filename=output_filename(filename, dialect))
            fingerprint = hashlib.sha256(encoded).hexdigest()[:12]
            message = (
                "✅ **Obfuscation complete**\n"
                f"**{config_name}** protection · **{result.vm_family}** VM · **{dialect}**\n"
                f"📦 {format_bytes(result.input_bytes)} → {format_bytes(result.output_bytes)} · "
                f"job `{job_id}` · `sha256:{fingerprint}`\n"
                f"🔧 {result.virtualized_literals} literals · {result.masked_integers} integers · "
                f"{result.renamed_locals} locals · {result.expanded_macros} macros"
            )
            if result.virtualized_functions:
                message += (
                    f"\n🧩 {result.virtualized_functions} VM function(s), "
                    f"{result.automatically_virtualized_functions} selected automatically"
                )
            if result.virtualized_functions:
                message += (
                    f"\n⚙️ VM IR: **{result.ir_instruction_count:,} instructions** · "
                    f"bytecode: **{result.bytecode_word_count:,} words**"
                )
                if result.packed_bytecode_bytes:
                    message += f" · packed: **{result.packed_bytecode_bytes:,} bytes**"
                if result.fused_instruction_count:
                    message += f" · fused: **{result.fused_instruction_count}**"
            if result.opaque_predicates or result.flattened_native_statements:
                message += (
                    f"\n🌀 Native flow: **{result.opaque_predicates} opaque** · "
                    f"**{result.flattened_native_statements} flattened**"
                )
            if result.anti_tamper_mode != "off":
                message += f"\n🛡️ VM integrity verification: **{result.anti_tamper_mode}**"
            if result.environment_assertions != "off":
                message += f" · environment: **{result.environment_assertions}**"
            delivered = await deliver_obfuscated_file(ctx, message, upload, job_id)
            if delivered:
                await asyncio.to_thread(usage_store.record_success, result.input_bytes, result.output_bytes)
            else:
                await asyncio.to_thread(usage_store.record_rejection)
        except (ValueError, FetchError, LexError) as exc:
            logger.warning("job=%s event=rejected error=%s", job_id, type(exc).__name__)
            await asyncio.to_thread(usage_store.record_rejection)
            await ctx.reply(f"❌ {exc}", mention_author=False)
        except discord.HTTPException:
            logger.warning("job=%s event=discord_upload_failed", job_id)
            await asyncio.to_thread(usage_store.record_rejection)
            await ctx.reply(
                "❌ Discord rejected the output upload. Try a lower config or smaller file.",
                mention_author=False,
            )


@bot.event
async def on_command_error(ctx: commands.Context, error: commands.CommandError) -> None:
    original = getattr(error, "original", error)
    if isinstance(original, commands.CommandNotFound):
        return
    if isinstance(original, DmOnlyCheckFailure):
        await ctx.reply("🔒 Lurith is DM-only. Open the bot profile and send this command privately.")
        return
    if isinstance(original, BlacklistedCheckFailure):
        await ctx.reply(f"⛔ You are blocked from using Lurith.\nReason: {original.entry.reason}")
        return
    if isinstance(original, commands.NotOwner):
        await ctx.reply("❌ This command is restricted to the Lurith owner.")
        return
    if isinstance(original, commands.MissingRequiredArgument):
        await ctx.reply(f"❌ Missing argument: `{original.param.name}`. Use `.help` or `.owner`.")
        return
    if isinstance(original, commands.BadArgument):
        await ctx.reply(f"❌ {original}")
        return
    if isinstance(original, commands.CheckFailure):
        await ctx.reply("❌ You cannot use that command.")
        return
    logger.error("Unhandled command error: %r", original)
    await ctx.reply("❌ An unexpected command error occurred. Try again later.")


async def run_services(token: str) -> None:
    health_runner = await start_health_server()
    try:
        await bot.start(token)
    finally:
        if health_runner is not None:
            await health_runner.cleanup()


def main() -> None:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    token = os.getenv("DISCORD_TOKEN")
    if not token:
        raise SystemExit("Set DISCORD_TOKEN in the environment (see .env.example).")
    if DISCORD_PUBLIC_KEY and not re.fullmatch(r"[0-9a-fA-F]{64}", DISCORD_PUBLIC_KEY):
        raise SystemExit("DISCORD_PUBLIC_KEY must be a 64-character hexadecimal key.")
    if ENVIRONMENT_ASSERTIONS not in {"off", "roblox"}:
        raise SystemExit("LURITH_ENVIRONMENT_ASSERTIONS must be 'off' or 'roblox'.")
    if OWNER_ID <= 0:
        raise SystemExit("BOT_OWNER_ID must be a positive Discord user ID.")
    default_config = get_config(DEFAULT_CONFIG)  # Fail fast on bad deployment settings.
    get_vm_family(DEFAULT_VM_FAMILY).validate_level(
        default_config.vm_polymorphism_level,
        default_config.name,
    )
    try:
        ready_parsers = verify_parser_readiness()
    except ParserUnavailableError as exc:
        raise SystemExit(f"Parser readiness check failed; refusing to start: {exc}") from exc
    logger.info("Baked parser readiness verified: %s", ", ".join(sorted(ready_parsers)))
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_services(token))


if __name__ == "__main__":
    main()
