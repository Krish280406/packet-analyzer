package com.dpi;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import com.dpi.engine.DPIEngine;
import com.dpi.engine.MultiThreadedDPIEngine;
import com.dpi.types.AppType;
import com.dpi.types.Connection;
import com.dpi.types.DPIStats;
import java.io.File;
import org.junit.Test;

public class EngineStatsTest {

    private static final String INPUT = "test_dpi.pcap";

    private DPIEngine single(String rule, String value) throws Exception {
        assumeTrue(new File(INPUT).exists());
        File out = File.createTempFile("stats_single", ".pcap");
        out.deleteOnExit();
        DPIEngine engine = new DPIEngine(INPUT, out.getAbsolutePath());
        if (rule != null) engine.addBlockRule(rule, value);
        assertTrue(engine.process());
        return engine;
    }

    private MultiThreadedDPIEngine multi(String rule, String value, int threads) throws Exception {
        assumeTrue(new File(INPUT).exists());
        File out = File.createTempFile("stats_multi", ".pcap");
        out.deleteOnExit();
        MultiThreadedDPIEngine engine = new MultiThreadedDPIEngine(INPUT, out.getAbsolutePath(), threads);
        if (rule != null) engine.addBlockRule(rule, value);
        assertTrue(engine.process());
        return engine;
    }

    @Test
    public void noRulesCountsEveryPacket() throws Exception {
        DPIStats s = single(null, null).getStats();
        assertEquals(77, s.getTotalPackets());
        assertEquals(5738, s.getTotalBytes());
        assertEquals(73, s.getTcpPackets());
        assertEquals(4, s.getUdpPackets());
        assertEquals(77, s.getForwardedPackets());
        assertEquals(0, s.getDroppedPackets());
    }

    @Test
    public void flowsAreLabelledByApp() throws Exception {
        DPIEngine engine = single(null, null);
        int youtube = 0, http = 0;
        for (Connection c : engine.getFlows().values()) {
            if (c.getAppType() == AppType.YOUTUBE) youtube++;
            if (c.getAppType() == AppType.HTTP) http++;
        }
        assertEquals(2, youtube);   // the TLS flow and the DNS lookup
        assertEquals(2, http);      // example.com and httpbin.org
    }

    @Test
    public void blockingYouTubeDropsTwoPackets() throws Exception {
        // This is the number the original README claimed.
        DPIStats s = single("app", "YouTube").getStats();
        assertEquals(2, s.getDroppedPackets());
        assertEquals(75, s.getForwardedPackets());
    }

    @Test
    public void blockingFacebookDomainDropsTwoPackets() throws Exception {
        DPIStats s = single("domain", "facebook.com").getStats();
        assertEquals(2, s.getDroppedPackets());
        assertEquals(75, s.getForwardedPackets());
    }

    @Test
    public void blockingIpDropsFivePacketsInBothEngines() throws Exception {
        assertEquals(5, single("ip", "192.168.1.50").getStats().getDroppedPackets());
        assertEquals(5, multi("ip", "192.168.1.50", 4).getStats().getDroppedPackets());
    }

    @Test
    public void multiThreadStatsMatchSingleThread() throws Exception {
        String[][] rules = {
            {"app", "YouTube"}, {"app", "Facebook"},
            {"domain", "facebook.com"}, {"ip", "192.168.1.50"},
        };
        for (String[] r : rules) {
            DPIStats a = single(r[0], r[1]).getStats();
            DPIStats b = multi(r[0], r[1], 4).getStats();
            assertEquals(r[1], a.getDroppedPackets(), b.getDroppedPackets());
            assertEquals(r[1], a.getForwardedPackets(), b.getForwardedPackets());
            assertEquals(77, b.getTotalPackets());
        }
    }
}
