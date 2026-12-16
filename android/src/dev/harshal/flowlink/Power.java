package dev.harshal.flowlink;

/** Battery policy for background discovery. Pure logic so it can be tested without a phone. */
final class Power {
    private Power() { }

    /**
     * How long to wait before the next hello broadcast. Other devices' hellos are answered at once and a network
     * change sends one immediately, so a quiet phone does not need to shout every few seconds.
     */
    static long helloIntervalMs(boolean lan, boolean anyPeerOnline) {
        if (!lan) return 60_000;              // mobile data only: nothing to find, and each packet wakes the radio
        return anyPeerOnline ? 10_000 : 20_000; // peers drop off after 30 s of silence, so stay well inside that
    }

    /** Known but silent peers get a unicast hello only every sixth round instead of every round. */
    static boolean unicastStalePeer(boolean peerOnline, long tickNo) {
        return peerOnline || tickNo % 6 == 0;
    }
}
