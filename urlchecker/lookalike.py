"""Spots addresses that imitate well-known sites: paypa1.com, dlscord.com, аpple.com (with a
Cyrillic "а"), paypal.com.login-check.xyz and similar.

Everything runs locally, with no API calls or quota. The result is advice shown next to the
scanner verdicts; it never marks a link as dangerous by itself.
"""

from __future__ import annotations

import codecs
import ipaddress
import unicodedata
from dataclasses import dataclass, field

# Also flag a brand name joined to other words, like discord-nitro-gift.com or
# steamcommunity-trade.ru. This is a very common Discord scam pattern; the cost is that fan and
# tool sites (discordjs.guide) get the same advisory warning. Kit chose to keep it on (2026-12-13).
FLAG_BRAND_WITH_EXTRA_WORDS = True


@dataclass(frozen=True)
class Brand:
    """Describes a site that scammers imitate."""
    name: str
    domains: tuple[str, ...]          # the brand's real sites; these and their subdomains are never flagged
    labels: tuple[str, ...] = ()      # names to compare against; defaults to each domain's first part
    typos: bool = True                # also flag one-letter typos (off where a real word is one letter away)
    not_typos: tuple[str, ...] = ()   # real words one letter away that aren't typos (goggle)
    country_sites: tuple[str, ...] = ()  # names with real country sites (google.com.br), fine on a country domain
    common_words: tuple[str, ...] = ()   # names that are ordinary words (apple): only flagged as a separate word

    def names(self) -> tuple[str, ...]:
        """Gets the names to compare host names against."""
        return self.labels or tuple(dict.fromkeys(d.split(".")[0] for d in self.domains))


# Sites people get phished for on Discord: accounts, game stores, payments and crypto.
BRANDS: tuple[Brand, ...] = (
    Brand("Discord", ("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.gift",
                      "discord.media", "discordstatus.com", "discord.new", "dis.gd"), labels=("discord", "discordapp"), not_typos=("discard",)),
    Brand("Steam", ("steamcommunity.com", "steampowered.com", "steamstatic.com", "steamgames.com", "steam.tv",
                    "steamcommunity-a.akamaihd.net", "steamuserimages-a.akamaihd.net", "steamcdn-a.akamaihd.net"),
          labels=("steamcommunity", "steampowered")),
    Brand("Epic Games", ("epicgames.com", "unrealengine.com", "fortnite.com"), labels=("epicgames", "fortnite")),
    Brand("Roblox", ("roblox.com", "rbxcdn.com")),
    Brand("Riot Games", ("riotgames.com", "leagueoflegends.com", "playvalorant.com"), labels=("riotgames", "leagueoflegends")),
    Brand("Minecraft", ("minecraft.net", "mojang.com", "minecraft.com"), labels=("minecraft", "mojang")),
    Brand("Blizzard", ("blizzard.com", "battle.net"), labels=("blizzard",)),
    Brand("PlayStation", ("playstation.com", "playstation.net", "sony.com"), labels=("playstation",)),
    Brand("Xbox", ("xbox.com", "xboxlive.com"), labels=("xbox",)),
    Brand("Nintendo", ("nintendo.com", "nintendo.net"), country_sites=("nintendo",)),
    Brand("Twitch", ("twitch.tv", "twitchcdn.net"), labels=("twitch",), typos=False),  # "switch"
    Brand("YouTube", ("youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com"), labels=("youtube",)),
    Brand("Google", ("google.com", "gmail.com", "goo.gl", "g.co", "googleapis.com", "gstatic.com", "google-analytics.com",
                     "googletagmanager.com", "googlevideo.com", "googlesyndication.com", "googleadservices.com"),
          labels=("google", "gmail"),
          not_typos=("goggle",), country_sites=("google",)),
    Brand("Microsoft", ("microsoft.com", "live.com", "outlook.com", "office.com", "office365.com",
                        "microsoftonline.com", "xbox.com"), labels=("microsoft", "microsoftonline")),
    Brand("Apple", ("apple.com", "icloud.com", "me.com"), labels=("apple", "icloud"),
          not_typos=("cloud",), country_sites=("apple",), common_words=("apple",)),
    Brand("Amazon", ("amazon.com", "amazon.co.uk", "amazon.de", "amzn.to", "a.co"), labels=("amazon",),
          country_sites=("amazon",), common_words=("amazon",)),
    Brand("PayPal", ("paypal.com", "paypal.me", "paypalobjects.com"), labels=("paypal",), country_sites=("paypal",)),
    Brand("Netflix", ("netflix.com",)),
    Brand("Spotify", ("spotify.com", "spotifycdn.com", "scdn.co")),
    Brand("Facebook", ("facebook.com", "facebook.net", "fbcdn.net", "fb.com", "fb.me", "meta.com"), labels=("facebook",)),
    Brand("Instagram", ("instagram.com", "cdninstagram.com")),
    Brand("WhatsApp", ("whatsapp.com", "whatsapp.net", "wa.me"), labels=("whatsapp",)),
    Brand("Twitter / X", ("twitter.com", "x.com", "t.co", "twimg.com"), labels=("twitter",), not_typos=("twister",)),
    Brand("Telegram", ("telegram.org", "t.me", "telegram.me"), labels=("telegram",), not_typos=("telegraf",)),
    Brand("TikTok", ("tiktok.com",)),
    Brand("Snapchat", ("snapchat.com",)),
    Brand("Reddit", ("reddit.com", "redd.it")),
    Brand("GitHub", ("github.com", "githubassets.com", "githubstatus.com")),
    Brand("Dropbox", ("dropbox.com",)),
    Brand("LinkedIn", ("linkedin.com", "lnkd.in"), labels=("linkedin",)),
    Brand("Coinbase", ("coinbase.com",)),
    Brand("Binance", ("binance.com",), typos=False),  # "finance"
    Brand("MetaMask", ("metamask.io",)),
    Brand("OpenSea", ("opensea.io",)),
)

# Hosting where anyone can publish under a subdomain (paypa1-login.github.io). These are never
# treated as official, and only the part in front of them is checked.
SHARED_HOSTING = (
    "github.io", "githubusercontent.com", "googleusercontent.com", "firebaseapp.com", "web.app",
    "appspot.com", "blogspot.com", "sites.google.com", "amazonaws.com", "cloudfront.net",
    "azurewebsites.net", "core.windows.net", "sharepoint.com", "onmicrosoft.com", "pages.dev", "workers.dev",
    "vercel.app", "netlify.app", "herokuapp.com", "glitch.me", "replit.app", "repl.co",
)

# Real sites whose names happen to contain a brand (fixers that embed tweets in Discord, and so on).
KNOWN_SITES = (
    "opensearch.org", "redditch.gov.uk", "fxtwitter.com", "vxtwitter.com", "fixupx.com", "fixvx.com",
    "vxtiktok.com", "tnktok.com", "ddinstagram.com", "instagramez.com", "rxddit.com", "vxreddit.com",
)

# Two-letter endings that are real countries where big brands run local sites (google.de, amazon.co.jp).
# Popular "vanity" endings (.io .gg .co .me .tv .cc .ly .to .ai) are left out: anyone can register those.
COUNTRY_TLDS = frozenset(
    "ae ar at au be bg br ca ch cl cn cz de dk eg es fi fr gr hk hu id ie il in it jp kr mx my nl no nz pe ph "
    "pk pl pt ro rs ru sa se sg sk th tr tw ua uk vn za".split()
)

# Second-level endings under country domains (example.co.uk, example.ne.jp), for naming the real owner.
SECOND_LEVEL = frozenset(
    "co com net org gov edu ac me ltd plc nhs sch ne or go gr ed lg ad nic mil gob".split()
)

# Brand names shorter than this only match on look-alike characters, not one-letter typos,
# because short names are a single letter away from too many ordinary words (apple: apply).
MIN_TYPO_LENGTH = 6

# Characters from other alphabets (and a few Latin extras) that look like plain Latin letters.
CONFUSABLES = {
    # Cyrillic
    "а": "a", "с": "c", "ԁ": "d", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j",
    "к": "k", "ӏ": "l", "о": "o", "р": "p", "ԛ": "q", "ѕ": "s", "ս": "u",
    "ԝ": "w", "х": "x", "у": "y", "ү": "y", "ɡ": "g",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y", "ω": "w",
    # Armenian
    "օ": "o", "ո": "n", "հ": "h", "ց": "g", "զ": "q",
    # Latin look-alikes
    "ı": "i", "ȷ": "j", "ł": "l", "ɑ": "a", "ɩ": "i",
}
DIGITS = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"}
MULTI = (("rn", "m"), ("vv", "w"))

# Mixing scripts in one label is normal in these combinations (Japanese, Korean, Chinese).
ALLOWED_MIXES = (
    {"LATIN", "CJK", "HIRAGANA", "KATAKANA"},
    {"LATIN", "CJK", "HANGUL"},
    {"LATIN", "CJK", "BOPOMOFO"},
)


@dataclass
class LookalikeReport:
    """Holds what the lookalike check found for one host name."""
    warnings: list[str] = field(default_factory=list)  # signs of imitation
    notes: list[str] = field(default_factory=list)     # neutral facts, e.g. an international address

    @property
    def suspicious(self) -> bool:
        """Checks whether there is at least one warning."""
        return bool(self.warnings)


def _decode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return codecs.decode(label[4:].encode("ascii"), "punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def _scripts(label: str) -> set[str]:
    scripts = set()
    for ch in label:
        # Lm "modifier letters" (Japanese ー and 々) belong to whatever they sit next to.
        if unicodedata.category(ch).startswith("L") and unicodedata.category(ch) != "Lm":
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                scripts.add("UNKNOWN")
    return scripts


def _skeletons(label: str) -> set[str]:
    """Plain-ASCII readings of ``label``: what a person might take it to say."""
    text = "".join(c for c in unicodedata.normalize("NFKD", label.lower()) if not unicodedata.combining(c))
    text = "".join(CONFUSABLES.get(c, DIGITS.get(c, c)) for c in text).replace("-", "")
    for many, one in MULTI:
        text = text.replace(many, one)
    # A "1" can stand in for an "l" (paypa1) or an "i" (g1thub).
    return {text.replace("1", "l"), text.replace("1", "i")}


def _within_one_edit(a: str, b: str) -> bool:
    """Checks whether ``a`` and ``b`` differ by one insertion, deletion, substitution or swap of neighbours."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diffs = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diffs) == 1 or (len(diffs) == 2 and diffs[1] == diffs[0] + 1
                                    and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]])
    short, long_ = sorted((a, b), key=len)
    i = next((i for i in range(len(short)) if short[i] != long_[i]), len(short))
    return short[i:] == long_[i + 1:]


def _owner(labels: list[str]) -> str:
    """Guesses the registrable domain (example.co.uk, example.com) without a public-suffix list."""
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_official(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for b in BRANDS for d in b.domains)


def _split_owner(labels: list[str]) -> tuple[list[str], str]:
    """The parts to check, and who really owns the host (example.co.uk, someone.github.io)."""
    host = ".".join(labels)
    for suffix in SHARED_HOSTING:
        if host.endswith("." + suffix):
            front = labels[: len(labels) - len(suffix.split("."))]
            return front, f"{front[-1]}.{suffix}"
    owner = _owner(labels)
    return labels[: len(labels) - len(owner.split(".")) + 1], owner


def _brand_warning(
    brand: Brand, text: str, skeletons: set[str], registrable: bool, owner: str, country: bool = False,
) -> str | None:
    """Explains why ``text`` (one part of a host name) imitates ``brand``, or returns None.

    The closest kind of match wins, checked across all the brand's names: the exact name on someone else's site,
    look-alike characters, a typo, then the name joined to other words.
    ``registrable`` means ``text`` is the site's own name (the "paypal" of paypal.co.uk), and
    ``country`` that it sits on a country domain (.de, .com.br), where brands run real sites."""
    names = brand.names()

    def real(name: str) -> str:
        return next((d for d in brand.domains if d.startswith(name + ".")), brand.domains[0])

    if text in names:
        if registrable:
            if text in brand.country_sites and country:
                return None  # google.com.br, amazon.fr: real country sites (not paypal.xyz)
            return f"Uses the name \"{text}\", but `{owner}` isn't {brand.name}'s site (`{real(text)}`)."
        if text in brand.common_words or not FLAG_BRAND_WITH_EXTRA_WORDS:
            return None
        return f"Has \"{text}\" in front, but the site really belongs to `{owner}`, not {brand.name}."

    for name in names:
        if name in skeletons:
            return f"Looks like `{real(name)}`, but it isn't {brand.name}'s site."
    if brand.typos and skeletons.isdisjoint(brand.not_typos):
        for name in names:
            if len(name) >= MIN_TYPO_LENGTH and any(_within_one_edit(s, name) for s in skeletons):
                return f"Looks like a misspelling of `{real(name)}`. It isn't {brand.name}'s site."
    if FLAG_BRAND_WITH_EXTRA_WORDS:
        # An ordinary-word brand only counts as a separate word (apple-id-verify, not pineapple).
        words = {w for part in text.split("-") if part for w in _skeletons(part)}
        for name in names:
            if len(name) >= 5 and (name in words if name in brand.common_words else any(name in s for s in skeletons)):
                return f"Uses the name \"{name}\", but this isn't {brand.name}'s site (`{real(name)}`)."
    return None


def check_host(host: str | None) -> LookalikeReport:
    """Checks a host name for signs that it imitates a well-known site.

    The report is empty for a missing host, an IP address, and official or known sites.
    """
    report = LookalikeReport()
    if not host:
        return report
    # NFKC first, as browsers do: full-width "ｄiscord.com" really opens discord.com.
    host = unicodedata.normalize("NFKC", host).lower().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return report  # an IP address imitates nothing by name
    except ValueError:
        pass
    if _is_official(host) or any(host == k or host.endswith("." + k) for k in KNOWN_SITES):
        return report

    labels = host.split(".")
    shown = [_decode_label(label) for label in labels]
    unicode_host = ".".join(shown)
    try:
        ascii_host = host if host.isascii() else host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = host
    if unicode_host != ascii_host:
        report.notes.append(f"International address: shown as `{unicode_host}`, really `{ascii_host}`.")

    flagged: set[str] = set()
    # Compare every part in front of the suffix (.com, .co.uk, .github.io...).
    checked, owner = _split_owner(labels)
    checked_shown = shown[: len(checked)]
    shared = any(owner.endswith("." + suffix) for suffix in SHARED_HOSTING)
    country = not shared and labels[-1] in COUNTRY_TLDS
    for i, text in enumerate(checked_shown):
        skeletons = _skeletons(text)
        registrable = i == len(checked_shown) - 1
        for brand in BRANDS:
            if brand.name not in flagged:
                warning = _brand_warning(brand, text, skeletons, registrable, owner, country)
                if warning:
                    report.warnings.append(warning)
                    flagged.add(brand.name)

    # A real domain used as the start of a longer address: paypal.com.account-check.xyz
    for brand in BRANDS:
        if brand.name in flagged:
            continue
        for domain in brand.domains:
            # Skip very short domains (t.co, x.com): they turn up inside ordinary names like x.com.br.
            # Skip the brand's own country sites (google.com.br, amazon.com.au).
            name = domain.split(".")[0]
            own_country_site = name in brand.country_sites and country and owner.split(".")[0] == name
            if len(name) >= 3 and f".{domain}." in f".{host}" and not own_country_site:
                report.warnings.append(
                    f"Starts with `{domain}`, but the site really belongs to `{owner}`, not {brand.name}."
                )
                flagged.add(brand.name)
                break

    # Look-alike letters, even when no brand matched. These go first so the cap below never drops them.
    brand_warnings, report.warnings = report.warnings, []
    for text in checked_shown:
        scripts = _scripts(text)
        if len(scripts) > 1 and not any(scripts <= allowed for allowed in ALLOWED_MIXES):
            names = " and ".join(s.title() for s in sorted(scripts))
            report.warnings.append(f"`{text}` mixes letters from different alphabets ({names}), a common trick to imitate a site.")
        elif (
            not flagged
            and not text.isascii()
            and scripts and scripts.isdisjoint({"LATIN"})
            and all(c in CONFUSABLES or not unicodedata.category(c).startswith("L") for c in text)
        ):
            reading = sorted(_skeletons(text))[0]
            report.warnings.append(f"`{text}` is written in {'/'.join(s.title() for s in scripts)} letters that look like \"{reading}\".")

    report.warnings = list(dict.fromkeys(report.warnings + brand_warnings))[:3]
    return report
