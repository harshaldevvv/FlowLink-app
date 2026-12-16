package dev.harshal.flowlink;

public class AnalyticsRulesTest {
    public static void main(String[] args) {
        long max = 1L << 50;
        check("zero", AnalyticsRules.roundBytes(0), 0L);
        check("negative", AnalyticsRules.roundBytes(-5), 0L);
        check("tiny", AnalyticsRules.roundBytes(1), 1024L);
        check("exact power", AnalyticsRules.roundBytes(2048), 2048L);
        check("round up", AnalyticsRules.roundBytes(2049), 4096L);
        check("cap", AnalyticsRules.roundBytes(Long.MAX_VALUE), max);
        check("below cap", AnalyticsRules.roundBytes(max - 1), max);

        check("first wait, low", AnalyticsRules.backoffMs(1, 0), 24000L);
        check("first wait, middle", AnalyticsRules.backoffMs(1, 0.5), 30000L);
        check("doubles", AnalyticsRules.backoffMs(2, 0.5), 60000L);
        check("max with jitter", AnalyticsRules.backoffMs(100, 1), 3600000L);

        check("clean", AnalyticsRules.clean(" Pixel 9é/\n", "[A-Za-z0-9 ]", 64), "Pixel 9");
        check("clean cut", AnalyticsRules.clean("1.2.3", "[0-9.]", 3), "1.2");
        check("clean empty", AnalyticsRules.clean("///", "[a-z]", 8), "unknown");
        check("clean null", AnalyticsRules.clean(null, "[a-z]", 8), "unknown");

        check("id", AnalyticsRules.isId("buy_lifetime2"), true);
        check("id 64", AnalyticsRules.isId(new String(new char[64]).replace('\0', 'a')), true);
        check("id 65", AnalyticsRules.isId(new String(new char[65]).replace('\0', 'a')), false);
        for (String bad : new String[] { null, "", "2a", "_a", "A", "a b", "a.b", "a/b", "a\n" }) {
            check("not an id: " + bad, AnalyticsRules.isId(bad), false);
        }
        System.out.println("analytics rules: ok");
    }

    private static void check(String what, Object got, Object want) {
        if (!got.equals(want)) {
            System.out.println("analytics rules FAILED: " + what + " gave " + got + ", expected " + want);
            System.exit(1);
        }
    }
}
