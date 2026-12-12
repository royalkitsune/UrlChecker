from urlchecker.cooldown import RateLimiter


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.day = "2026-01-01"


def make(cooldown=30, daily=3):
    c = Clock()
    return c, RateLimiter(cooldown, daily, clock=lambda: c.now, today=lambda: c.day)


def test_cooldown_per_user():
    c, rl = make()
    assert rl.retry_after(1) == 0
    rl.record(1)
    assert rl.retry_after(1) == 30
    assert rl.retry_after(2) == 0  # other users unaffected
    c.now += 25
    assert rl.retry_after(1) == 5
    c.now += 5
    assert rl.retry_after(1) == 0


def test_daily_limit_resets():
    c, rl = make(cooldown=0, daily=2)
    rl.record(1)
    rl.record(2)
    assert rl.daily_limit_reached()
    c.day = "2026-01-02"
    assert not rl.daily_limit_reached()


def test_zero_daily_limit_means_unlimited():
    _, rl = make(cooldown=0, daily=0)
    for i in range(50):
        rl.record(i)
    assert not rl.daily_limit_reached()
