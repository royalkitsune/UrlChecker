# UrlChecker

A small Discord bot that lets your friends check whether a link is dangerous before they click it.

```
/scan url:example.com
```

The bot replies with an embed: green if the link isn't on any known threat list, red (with the threat
types) if it is. Links in the reply are defanged (`hxxp://example[.]com`) so nobody clicks a bad one by accident.
Add `private:True` to show the result only to yourself. Each result also links to Google's free
[Transparency Report](https://transparencyreport.google.com/safe-browsing/search) page for the site, which shows
its current Safe Browsing status and when Google last checked it.

You can also right-click (or long-press on mobile) any message and pick **Apps > Scan links**. The bot checks up to
5 links from that message and shows the result only to you.

**What it checks today:** [Google Safe Browsing](https://developers.google.com/safe-browsing), Google's lists
of known phishing, malware and unwanted-software sites. That's a list lookup, not a live scan: a brand-new
phishing page that Google hasn't seen yet will come back clean. A live page scan (urlscan.io) is planned as a
second backend.

## Setup

Requires Python 3.12 or newer (3.13 or 3.14 recommended). Python 3.10 reached end of life in October 2026.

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

### Settings

| Variable | Required | Default | What it does |
|---|---|---|---|
| `DISCORD_TOKEN` | yes | | Bot token |
| `SAFE_BROWSING_API_KEY` | yes | | Google API key |
| `SCAN_COOLDOWN_SECONDS` | no | `30` | How long each person waits between scans |
| `DAILY_SCAN_LIMIT` | no | `2000` | Total scans per day across everyone (`0` = no cap) |
| `DISCORD_GUILD_IDS` | no | | Comma-separated server IDs for instant command registration |

Cooldowns and the daily count live in memory, so they reset when the bot restarts. Results are reused for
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
- `urlchecker/scanners/`: one module per scanning backend, all implementing `Scanner` from `base.py`; `cache.py` wraps any backend with a short result cache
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

Create `urlchecker/scanners/<name>.py` with a class that subclasses `Scanner` and returns a `ScanResult`
(or raises `ScanError` with a friendly message), then add it to the `scanners` list in `bot.py`. All backends
run at the same time, and one failing backend doesn't stop the others from reporting.
