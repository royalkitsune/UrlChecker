"""Turns scan results into Discord embeds."""

from __future__ import annotations

import discord

from .expand import Expansion
from .lookalike import LookalikeReport
from .scanners import ScanResult, Verdict

COLORS = {
    Verdict.SAFE: discord.Colour.green(),
    Verdict.MALICIOUS: discord.Colour.red(),
    Verdict.UNKNOWN: discord.Colour.light_grey(),
}

ICONS = {Verdict.SAFE: "✅", Verdict.MALICIOUS: "⛔", Verdict.UNKNOWN: "❔"}


LOOKALIKE_FIELD = "⚠️ Lookalike address"

MAX_SHOWN_URL = 300  # keeps the embed well under Discord's size limits


def defang(url: str) -> str:
    """Make a URL unclickable so a dangerous link isn't one tap away."""
    shown = url if len(url) <= MAX_SHOWN_URL else url[:MAX_SHOWN_URL] + "…"
    return shown.replace("http", "hxxp", 1).replace(".", "[.]")


def overall_verdict(results: list[ScanResult]) -> Verdict:
    """Combines the verdicts: any malicious result wins, then any safe one, else unknown."""
    verdicts = {r.verdict for r in results}
    if Verdict.MALICIOUS in verdicts:
        return Verdict.MALICIOUS
    # A scanner that couldn't decide (urlscan refused the link or was slow) doesn't undo
    # another scanner's clean answer; its own field still says what happened.
    if Verdict.SAFE in verdicts:
        return Verdict.SAFE
    return Verdict.UNKNOWN


HEADLINES = {
    Verdict.SAFE: "No known threats found",
    Verdict.MALICIOUS: "Warning: this link is likely dangerous",
    Verdict.UNKNOWN: "Couldn't get a clear answer",
}


FOOTER = "Checks known-bad lists only. A clean result doesn't guarantee a site is safe."
LIVE_FOOTER = "Checks known-bad lists and a live page scan. A clean result doesn't guarantee a site is safe."


def build_embed(
    url: str,
    results: list[ScanResult],
    errors: list[str],
    notes: list[tuple[str, str]] = (),
    live_scan: bool = False,
    incomplete: bool = False,
    expansion: Expansion | None = None,
    lookalike: LookalikeReport | None = None,
) -> discord.Embed:
    """Builds the embed for one link.

    ``notes`` are extra (name, text) fields that don't change the verdict, such as "scanning..." or
    "skipped". ``incomplete`` means that a main scanner failed, so a clean result can't be called
    safe. ``lookalike`` warnings are shown first but never change the verdict: they're one more
    thing to weigh, not a judgment (Kit's decision)."""
    verdict = overall_verdict(results) if results else Verdict.UNKNOWN
    if incomplete and verdict is Verdict.SAFE:
        verdict = Verdict.UNKNOWN
    description = f"`{defang(url)}`"
    if expansion is not None and expansion.expanded:
        description += f"\n↪️ Leads to `{defang(expansion.final)}`"
    embed = discord.Embed(
        title=f"{ICONS[verdict]} {HEADLINES[verdict]}",
        description=description,
        colour=COLORS[verdict],
    )
    if lookalike is not None and lookalike.warnings:
        embed.add_field(
            name=LOOKALIKE_FIELD,
            value="\n".join(f"• {w}" for w in lookalike.warnings)[:1024],
            inline=False,
        )
    for result in results:
        verdict_line, _, more = result.details.partition("\n")
        lines = [f"{ICONS[result.verdict]} {verdict_line}"]
        lines += [f"• {t}" for t in result.threats]
        if more:
            lines.append(more)
        if result.report_url:
            lines.append(f"[More details]({result.report_url})")
        embed.add_field(name=result.scanner, value="\n".join(lines)[:1024], inline=False)
    if expansion is not None and expansion.problem:
        if expansion.expanded:
            text = f"Stopped following it: {expansion.problem}. Checked the last address it led to."
        else:
            text = f"Couldn't follow it: {expansion.problem}. Checked the short link itself."
        embed.add_field(name="Short link", value=text[:1024], inline=False)
    if lookalike is not None:
        for note in lookalike.notes:
            embed.add_field(name="Address", value=note[:1024], inline=False)
    for name, text in notes:
        embed.add_field(name=name, value=text[:1024], inline=False)
    for error in errors:
        embed.add_field(name="Problem", value=error[:1024], inline=False)
    embed.set_footer(text=LIVE_FOOTER if live_scan else FOOTER)
    return embed


MESSAGE_LIMIT = 6000  # Discord's limit on the total text of all embeds in one message


def _shorten_line(line: str, limit: int) -> str:
    if len(line) <= limit:
        return line
    if line.endswith("`"):
        return line[: limit - 2] + "…`"
    return line[: limit - 1] + "…"


def fit_to_message(embeds: list[discord.Embed]) -> list[discord.Embed]:
    """Shortens fields until all embeds fit in one Discord message.

    Each long field keeps its first line (the verdict) and last line (the report link); the
    lines in between go first. Only several long links with full urlscan.io details need it.
    """
    for keep in (1, 0):
        if sum(len(e) for e in embeds) <= MESSAGE_LIMIT:
            break
        for embed in embeds:
            for i, f in enumerate(embed.fields):
                if f.name == LOOKALIKE_FIELD:
                    continue  # a short list of equal warnings, not "verdict, details, link"
                lines = f.value.split("\n")
                if len(lines) > 2 + keep:
                    value = "\n".join([lines[0], *lines[1:1 + keep], lines[-1]])
                    embed.set_field_at(i, name=f.name, value=value, inline=f.inline)
    # Descriptions hold the defanged URL; shorten them before cutting field text.
    # Each line (the link, and "Leads to" for a short link) is cut on its own, keeping its code span closed.
    if sum(len(e) for e in embeds) > MESSAGE_LIMIT:
        for embed in embeds:
            if embed.description and len(embed.description) > 300:
                lines = embed.description.split("\n")
                embed.description = "\n".join(_shorten_line(line, 300 // len(lines)) for line in lines)
    # Still too long (several very long URLs): cut the longest fields' text until it fits.
    over = sum(len(e) for e in embeds) - MESSAGE_LIMIT
    fields = sorted(
        ((e, i) for e in embeds for i in range(len(e.fields))),
        key=lambda ei: len(ei[0].fields[ei[1]].value),
        reverse=True,
    )
    for embed, i in fields:
        if over <= 0:
            break
        f = embed.fields[i]
        # Never cut through a trailing report link: cut the text before it instead.
        head, sep, last = f.value.rpartition("\n")
        if sep and last.startswith("[More details]("):
            body, tail = head, sep + last
        else:
            body, tail = f.value, ""
        cut = min(over + 1, len(body) - 1)
        if cut <= 0:
            continue
        value = body[: len(body) - cut] + "…" + tail
        embed.set_field_at(i, name=f.name, value=value, inline=f.inline)
        over -= cut - 1
    return embeds
