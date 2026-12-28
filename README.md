# UrlChecker

A small Discord bot that lets your friends check whether a link is dangerous before they click it.

```
/scan url:example.com
```

The bot replies with an embed: green if the link isn't on any known threat list, red (with the threat
types) if it is, and grey if it couldn't get a clear answer, such as when Safe Browsing can't be reached. Links in the reply are defanged (`hxxp://example[.]com`) so nobody clicks a bad one by accident.
Add `private:True` to show the result only to yourself. Each result also links to Google's free
[Transparency Report](https://transparencyreport.google.com/safe-browsing/search) page for the site, which shows
its current Safe Browsing status and when Google last checked it.

You can also right-click (or long-press on mobile) any message and pick **Apps > Scan links**. The bot checks up to
5 links from that message and shows the result only to you.

**What it checks today:** [Google Safe Browsing](https://developers.google.com/safe-browsing), Google's lists
of known phishing, malware, and unwanted-software sites. That's a list lookup, not a live scan: a brand-new
phishing page that Google hasn't seen yet comes back clean.

If you add a free [urlscan.io](https://urlscan.io) key, links that Google doesn't flag also get a live page scan:

- urlscan.io opens the page in a real browser. The bot then edits its reply to add urlscan's verdict and a link
  to the full report, usually within a minute.
- Links that Google already flags skip the live scan, so they don't use urlscan quota.
- Before it starts a scan, the bot checks the 3 most recent urlscan.io scans of the exact same link from the
  last 24 hours (configurable). If one flagged the link, the bot reuses that result, which is instant and uses no
  scan quota.
- A clean result is never reused, because a page can be swapped for a phishing page after it was scanned.

**Short links:** the bot follows links from known shorteners (bit.ly, tinyurl.com, t.co, and others) first, so
the scanners check where the link really goes. The reply shows that destination. Safe Browsing checks the short
link itself as well as its destination, because Google also lists individual short links.

To keep its server safe, the bot limits how it follows a short link:

- It only contacts the shortener services themselves. It reads where they point and stops there, and never loads
  the destination page. Safe Browsing and urlscan.io do that from their own servers.
- It refuses to connect to private or internal network addresses.
- It sends HEAD requests. If a shortener only redirects on GET, the bot uses GET without reading the page.
- It follows at most 5 redirects and gives up after 10 seconds.

**Lookalike warnings:** the bot also checks the address itself for signs it imitates a well-known site: look-alike
characters (`paypa1.com`, `stearncommunity.com`, a Cyrillic "а" in `аpple.com`), mixed alphabets in punycode
(`xn--...`) addresses, one-letter misspellings (`dlscord.com`), a real domain used as the start of another
(`paypal.com.login-check.xyz`), and a brand name joined to other words (`discord-nitro-gift.com`). This runs
locally with no quota. It's a warning shown alongside the scanner results and never changes the verdict, so a fan
site with "discord" in its name may get the warning too. Brand names that are ordinary words (apple, amazon) only
count as a separate word, set off by hyphens, so `pineapple.com` isn't flagged. On sites such as `github.io`, where
anyone can publish, the bot checks the name in front of `github.io`. The brand list is `BRANDS` in `urlchecker/lookalike.py`.

## Setup

Requires Python 3.12 or newer (3.13 or 3.14 recommended).

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # Windows: copy .env.example .env
```

Fill in `.env` (it's gitignored, so your keys never get committed), then run:

```bash
python bot.py
```

### 1. Create the Discord bot

1. Go to the [Discord Developer Portal](https://discord.com/developers/applications) and click **New Application**.
2. Open **Bot**, click **Reset Token**, and put the token in `.env` as `DISCORD_TOKEN`.
   No privileged intents are needed, so leave those switches off.
3. Open **OAuth2 > URL Generator**, tick the `bot` and `applications.commands` scopes, and under bot permissions
   tick **Send Messages** and **Embed Links**. Open the generated URL to invite the bot to your server.
4. Optional, for testing: put your server's ID in `DISCORD_GUILD_IDS` so the commands appear instantly.
   (Turn on Developer Mode in Discord, then right-click the server and choose **Copy Server ID**.)
   Without it, the command registers globally and can take up to an hour to appear the first time.

### 2. Get a free Safe Browsing key

The Safe Browsing API has no cost ([usage limits](https://developers.google.com/safe-browsing/v4/usage-limits)).

1. Sign in to the [Google Cloud Console](https://console.cloud.google.com/) and create a new project
   (for example "urlchecker").
2. Go to **APIs & Services > Library**, search for **Safe Browsing API**, and click **Enable**.
3. Go to **APIs & Services > Credentials**, click **Create credentials > API key**, and copy the key into
   `.env` as `SAFE_BROWSING_API_KEY`.
4. Recommended: click the new key, and under **API restrictions** choose **Restrict key > Safe Browsing API**.
   If the key ever leaks, it can't be used for anything else.

Your daily quota is shown under **APIs & Services > Safe Browsing API > Quotas**.

**Terms:** the free Safe Browsing API is for non-commercial use only. A bot for your friends is fine; don't
charge for it. See [Permitted use](https://developers.google.com/safe-browsing/reference/Appropriate.Usage).

### 3. Optional: get a free urlscan.io key

1. Create a free account at [urlscan.io](https://urlscan.io/user/signup/) and sign in.
2. Open **Settings & API**, create an API key, and put it in `.env` as `URLSCAN_API_KEY`.
3. Check your quotas on the account page. Free accounts get 50 private and 1,000 unlisted scans a day. Set `URLSCAN_DAILY_LIMIT` below the quota for the visibility you pick, so you still have some scans left to run on urlscan.io yourself. The default of 500 is higher than the private
quota, so lower it if you use `private`. If urlscan.io reports that you reached a limit, the bot says so and
skips live scans until the limit resets.

**Visibility:** the bot sends every scan as `unlisted` by default: it stays out of urlscan's public search, but vetted urlscan Pro subscribers can find it. `private` scans can only be seen by someone who has the scan's link, but free accounts only get 50 a day. `public` scans are visible to everyone, so avoid it for links your friends share. Don't scan links that contain personal information.

**Terms:** urlscan.io's [terms](https://urlscan.io/terms/) allow personal, non-commercial use within the quotas.

### Settings

| Variable | Required | Default | What it does |
|---|---|---|---|
| `DISCORD_TOKEN` | yes | | Bot token |
| `SAFE_BROWSING_API_KEY` | yes | | Google API key |
| `SCAN_COOLDOWN_SECONDS` | no | `30` | How long each person waits between scans |
| `DAILY_SCAN_LIMIT` | no | `2000` | Total scans per day across everyone (`0` = no cap) |
| `URLSCAN_API_KEY` | no | | urlscan.io key; leave empty to skip live scans |
| `URLSCAN_VISIBILITY` | no | `unlisted` | `unlisted`, `private` or `public` |
| `URLSCAN_DAILY_LIMIT` | no | `500` | urlscan.io scans per day across everyone (`0` = no cap) |
| `URLSCAN_CACHE_SECONDS` | no | `3600` | How long the bot keeps a flagged urlscan.io result in memory (clean results are never kept) |
| `URLSCAN_TIMEOUT_SECONDS` | no (15 to 600) | `90` | How long to wait for a live scan before giving up |
| `URLSCAN_REUSE_HOURS` | no | `24` | When the bot has no result in memory, how many hours back it searches urlscan.io for a scan that flagged the same link (`0` = always scan fresh) |
| `DISCORD_GUILD_IDS` | no | | Comma-separated server IDs for instant command registration |

Cooldowns and the daily count live in memory, so they reset when the bot restarts. Safe Browsing results are reused for
5 minutes (or less, if Google says a warning expires sooner), so repeat scans of the same link don't use API
quota. Scanning several links with **Scan links** counts each link toward the daily limit.

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

Layout:

- `bot.py`: entry point, wires settings, scanners and the cog together
- `urlchecker/cog.py`: the `/scan` and **Scan links** commands
- `urlchecker/scanners/`: one module per scanning backend (`safe_browsing.py`, `urlscan.py`), all implementing `Scanner` from `base.py`; `cache.py` wraps any backend with a result cache
- `urlchecker/expand.py`: follows short links
- `urlchecker/lookalike.py`: warns about addresses that imitate well-known sites
- `urlchecker/cooldown.py`, `url_utils.py`, `embeds.py`, `config.py`: helpers

### CI/CD

`.github/workflows/ci-cd.yml` runs on every pull request and every push to `main`:

- **Tests** (`pytest`) on Python 3.14, the same version as the server
- **Dependency scan** (`pip-audit`) for known vulnerabilities in `requirements.txt`
- **Secret scan** (`gitleaks`) over the whole git history

When all three pass on `main`, the **deploy** job SSHes into the server with a key that can only run
`deploy/deploy.sh`. That script switches the server's checkout to the latest `main`, updates the
packages and restarts the `urlchecker` systemd service. It needs three repository secrets:
`DEPLOY_HOST` (server IP), `DEPLOY_SSH_KEY` (the CI deploy private key) and `DEPLOY_KNOWN_HOSTS`
(the server's SSH host key line).

### Adding another scanner

Create `urlchecker/scanners/<name>.py` with a class that subclasses `Scanner` and returns a `ScanResult` (or raises `ScanError` with a friendly message), then add it to the `scanners` list in `bot.py`. Fast scanners run together, and one failing doesn't stop the others. Set `slow = True` on a scanner that takes more than a few seconds: slow scanners run after the fast ones, only for links no fast scanner flagged, and the bot edits its reply when they finish.
