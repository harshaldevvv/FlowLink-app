package dev.harshal.flowlink;

/**
 * Trial arithmetic, kept free of Android classes so tests/run.ps1 can check it.
 * This is an honest-user lock, not copy protection: clearing the app's data restarts the trial.
 */
final class License {
    private License() { }

    static final int TRIAL_DAYS = 14;
    static final long DAY_MS = 86_400_000L;

    /** Days left, 0 once the trial is over. lastSeen stops a clock turned back from extending it. */
    static int daysLeft(long firstRun, long lastSeen, long now) {
        long left = TRIAL_DAYS * DAY_MS - (Math.max(now, lastSeen) - firstRun);
        if (left <= 0) return 0;
        return (int) Math.min((left + DAY_MS - 1) / DAY_MS, TRIAL_DAYS);
    }
}
