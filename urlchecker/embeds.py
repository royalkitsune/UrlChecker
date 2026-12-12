"""Turn scan results into Discord embeds."""

from __future__ import annotations

import discord

from .scanners import ScanResult, Verdict

COLORS = {
    Verdict.SAFE: discord.Colour.green(),
    Verdict.MALICIOUS: discord.Colour.red(),
    Verdict.UNKNOWN: discord.Colour.light_grey(),
}

ICONS = {Verdict.SAFE: "✅", Verdict.MALICIOUS: "⛔", Verdict.UNKNOWN: "❔"}


MAX_SHOWN_URL = 300  # keeps the embed well under Discord's size limits


def defang(url: str) -> str:
    """Make a URL unclickable so a dangerous link isn't one tap away."""
    shown = url if len(url) <= MAX_SHOWN_URL else url[:MAX_SHOWN_URL] + "…"
    return shown.replace("http", "hxxp", 1).replace(".", "[.]")


def overall_verdict(results: list[ScanResult]) -> Verdict:
    verdicts = {r.verdict for r in results}
    if Verdict.MALICIOUS in verdicts:
        return Verdict.MALICIOUS
    if verdicts == {Verdict.SAFE}:
        return Verdict.SAFE
    return Verdict.UNKNOWN


HEADLINES = {
    Verdict.SAFE: "No known threats found",
    Verdict.MALICIOUS: "Warning: this link is likely dangerous",
    Verdict.UNKNOWN: "Couldn't get a clear answer",
}


def build_embed(url: str, results: list[ScanResult], errors: list[str]) -> discord.Embed:
    verdict = overall_verdict(results) if results else Verdict.UNKNOWN
    embed = discord.Embed(
        title=f"{ICONS[verdict]} {HEADLINES[verdict]}",
        description=f"`{defang(url)}`",
        colour=COLORS[verdict],
    )
    for result in results:
        lines = [f"{ICONS[result.verdict]} {result.details}"]
        lines += [f"• {t}" for t in result.threats]
        if result.report_url:
            lines.append(f"[More details]({result.report_url})")
        embed.add_field(name=result.scanner, value="\n".join(lines)[:1024], inline=False)
    for error in errors:
        embed.add_field(name="Problem", value=error[:1024], inline=False)
    embed.set_footer(
        text="Checks known-bad lists only. A clean result doesn't guarantee a site is safe."
    )
    return embed
