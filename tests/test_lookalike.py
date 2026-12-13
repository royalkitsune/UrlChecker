import pytest

from urlchecker.lookalike import _within_one_edit, check_host


@pytest.mark.parametrize("host, expected", [
    ("paypa1.com", "Looks like `paypal.com`"),                   # digit for a letter
    ("g1thub.com", "Looks like `github.com`"),                   # 1 for i
    ("stearncommunity.com", "Looks like `steamcommunity.com`"),  # rn for m
    ("xn--pple-43d.com", "Looks like `apple.com`"),              # Cyrillic а, punycode form
    ("аpple.com", "Looks like `apple.com`"),                     # Cyrillic а, as typed
    ("xn--80ak6aa92e.com", "Looks like `apple.com`"),            # all-Cyrillic аррӏе
    ("pay-pal.com", "Looks like `paypal.com`"),
    ("dlscord.com", "misspelling of `discord.com`"),
    ("steamcommunlty.com", "misspelling of `steamcommunity.com`"),
    ("yuotube.com", "misspelling of `youtube.com`"),             # swapped letters
    ("discordap.com", "misspelling of `discordapp.com`"),
    ("login.paypa1.co.uk", "Looks like `paypal.com`"),           # in a subdomain-bearing host
    ("paypal.com.login-check.xyz", "really belongs to `login-check.xyz`"),
    ("discord-nitro-gift.com", 'Uses the name "discord"'),       # brand with extra words (Kit's choice)
    ("steamcommunity-trade.ru", 'Uses the name "steamcommunity"'),
    ("paypal-secure-login.com", 'Uses the name "paypal"'),
    ("apple-id-verify.com", 'Uses the name "apple"'),                  # ordinary-word brand as its own word
    ("steamcommunity.ru", "`steamcommunity.ru` isn't Steam's site"),   # exact name, wrong TLD
    ("paypal.login-check.xyz", "really belongs to `login-check.xyz`"),  # exact name as a subdomain
    ("discord.gift-claim.ru", "really belongs to `gift-claim.ru`"),
    ("paypa1-login.github.io", 'Uses the name "paypal"'),              # shared hosting is still checked
    ("xn--pple-43d.github.io", "Looks like `apple.com`"),
    ("discord-nitro.googleusercontent.com", 'Uses the name "discord"'),
    ("paypal.github.io", "`paypal.github.io` isn't PayPal's site"),     # country-site exemption needs a country domain
    ("paypal.xyz", "`paypal.xyz` isn't PayPal's site"),
    ("paypal.io", "`paypal.io` isn't PayPal's site"),                  # .io isn't a country site
    ("google.co", "`google.co` isn't Google's site"),
    ("gmail.com.br", "isn't Google's site"),                            # gmail has no country sites
    ("icloud.com.ru", "isn't Apple's site"),
    ("findmyicloud.com", 'Uses the name "icloud"'),                     # icloud isn't an ordinary word
    ("discord.me.uk", "`discord.me.uk` isn't Discord's site"),         # me.uk is a suffix, not the owner
])
def test_flags_imitations(host, expected):
    report = check_host(host)
    assert report.suspicious
    assert any(expected in w for w in report.warnings), report.warnings


@pytest.mark.parametrize("host", [
    "paypal.com", "www.paypal.com", "discord.com", "cdn.discordapp.com", "discord.gg", "steamcommunity.com",
    "store.steampowered.com", "google.de", "youtu.be", "example.com", "apply.com", "finance.yahoo.com",
    "switch.com", "steamdb.info", "x.com.br", "192.168.1.1", "[2001:db8::1]", "", None,
    "google.com.br", "amazon.com.au", "paypal.com.au", "kit.github.io", "bucket.s3.amazonaws.com",
    "pineapple.com", "applebees.com", "outlookindia.com", "apple.farm.com", "goggle.com", "telegraf.io",
    "outlook.office365.com", "コーヒー.jp", "佐々木.jp", "cloud.digitalocean.com", "cloud.oracle.com",
    "fonts.googleapis.com", "www.google-analytics.com", "www.youtube-nocookie.com", "connect.facebook.net",
    "scontent.cdninstagram.com", "github.githubassets.com", "open.spotifycdn.com", "nintendo.co.jp",
    "opensearch.org", "fxtwitter.com", "vxtiktok.com", "redditch.gov.uk", "twister.com", "discard.com",
    "steamcommunity-a.akamaihd.net", "ｄiscord.com",
])
def test_leaves_ordinary_hosts_alone(host):
    assert not check_host(host).suspicious


def test_international_address_is_a_note_not_a_warning():
    report = check_host("münchen.de")
    assert not report.suspicious
    assert report.notes == ["International address: shown as `münchen.de`, really `xn--mnchen-3ya.de`."]
    assert check_host("xn--mnchen-3ya.de").notes == report.notes


def test_japanese_mix_is_allowed_but_latin_cyrillic_is_not():
    assert not check_host("日本語テスト.jp").suspicious
    report = check_host("examplе.com")  # Cyrillic е at the end
    assert any("mixes letters from different alphabets (Cyrillic and Latin)" in w for w in report.warnings)


def test_at_most_three_warnings_and_mixed_alphabets_kept():
    warnings = check_host("xn--pple-43d.paypa1.dlscord.com").warnings
    assert len(warnings) == 3 and "mixes letters from different alphabets" in warnings[0]


def test_within_one_edit():
    assert _within_one_edit("discord", "dlscord")       # substitution
    assert _within_one_edit("discord", "disscord")      # insertion
    assert _within_one_edit("discord", "discrd")        # deletion
    assert _within_one_edit("youtube", "yuotube")       # neighbour swap
    assert not _within_one_edit("discord", "discord")
    assert not _within_one_edit("discord", "dsicrod")
