package dev.harshal.flowlink;

public class LicenseTest {
    public static void main(String[] args) {
        long d = License.DAY_MS, start = 1_000_000_000_000L;
        check("first day", License.daysLeft(start, start, start), 14);
        check("one ms later", License.daysLeft(start, start, start + 1), 14);
        check("last day", License.daysLeft(start, start, start + 14 * d - 1), 1);
        check("over", License.daysLeft(start, start, start + 14 * d), 0);
        check("clock turned back", License.daysLeft(start, start + 20 * d, start), 0);
        check("rolled back mid-trial", License.daysLeft(start, start + 10 * d, start + d), 4);
        check("rolled back after the end", License.daysLeft(start, start + 14 * d, start + d), 0);
        check("clock before first run", License.daysLeft(start, start, start - 5 * d), 14);
        System.out.println("license trial: ok");
    }

    private static void check(String what, int got, int want) {
        if (got != want) {
            System.out.println("license trial FAILED: " + what + " gave " + got + ", expected " + want);
            System.exit(1);
        }
    }
}
