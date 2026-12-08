package com.dpi.engine;

import com.dpi.types.FiveTuple;

public class FlowAffinity {

    // Same value for both directions of a flow
    public static int hash(FiveTuple t) {
        long ipLow = Math.min(t.getSrcIp(), t.getDstIp());
        long ipHigh = Math.max(t.getSrcIp(), t.getDstIp());
        long portLow = Math.min(t.getSrcPort(), t.getDstPort());
        long portHigh = Math.max(t.getSrcPort(), t.getDstPort());

        long h = ipLow * 0x9E3779B97F4A7C15L;
        h ^= (h >>> 32);
        h = (h + ipHigh) * 0x9E3779B97F4A7C15L;
        h ^= (h >>> 29);
        h = (h + ((portLow << 16) | portHigh)) * 0xBF58476D1CE4E5B9L;
        h ^= (h >>> 32);
        h = (h + t.getProtocol()) * 0x94D049BB133111EBL;
        h ^= (h >>> 31);
        return (int) (h ^ (h >>> 32));
    }

    public static int workerFor(FiveTuple t, int numWorkers) {
        return Math.floorMod(hash(t), numWorkers);
    }
}
