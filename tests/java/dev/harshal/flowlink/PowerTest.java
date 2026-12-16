package dev.harshal.flowlink;

public class PowerTest {
    static int failed;

    static void eq(String what, Object a, Object b) {
        if (!a.equals(b)) { failed++; System.out.println("FAIL " + what + ": " + a + " != " + b); }
    }

    public static void main(String[] args) {
        eq("mobile data", Power.helloIntervalMs(false, true), 60_000L);
        eq("mobile data, no peers", Power.helloIntervalMs(false, false), 60_000L);
        eq("lan with peers", Power.helloIntervalMs(true, true), 10_000L);
        eq("lan idle", Power.helloIntervalMs(true, false), 20_000L);
        // every interval stays inside the 30 s window in which a device counts as online
        eq("lan idle under window", Power.helloIntervalMs(true, false) < 30_000L, true);
        eq("online peer every tick", Power.unicastStalePeer(true, 1), true);
        for (long t : new long[]{0, 6, 12}) eq("stale peer on tick " + t, Power.unicastStalePeer(false, t), true);
        for (long t : new long[]{1, 2, 5, 7, 11}) eq("stale peer skipped on tick " + t, Power.unicastStalePeer(false, t), false);
        if (failed > 0) { System.out.println(failed + " failed"); System.exit(1); }
        System.out.println("PowerTest ok");
    }
}
