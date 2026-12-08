package com.dpi;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import com.dpi.engine.FlowAffinity;
import com.dpi.engine.MultiThreadedDPIEngine;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.RawPacket;
import com.dpi.types.FiveTuple;
import com.dpi.util.IpUtils;
import java.io.File;
import java.util.Random;
import org.junit.Test;

public class FlowAffinityTest {

    private FiveTuple t(String a, int pa, String b, int pb) {
        return new FiveTuple(IpUtils.toLong(a), IpUtils.toLong(b), pa, pb, (byte) 6);
    }

    @Test
    public void bothDirectionsOfAFlowHashTheSame() {
        FiveTuple c2s = t("192.168.1.100", 50000, "142.250.185.206", 443);
        assertEquals(FlowAffinity.hash(c2s), FlowAffinity.hash(c2s.reverse()));
        assertEquals(FlowAffinity.workerFor(c2s, 8), FlowAffinity.workerFor(c2s.reverse(), 8));
    }

    @Test
    public void equalTuplesGoToTheSameWorker() {
        int a = FlowAffinity.workerFor(t("10.0.0.5", 40000, "1.2.3.4", 443), 4);
        int b = FlowAffinity.workerFor(t("10.0.0.5", 40000, "1.2.3.4", 443), 4);
        assertEquals(a, b);
    }

    @Test
    public void workerIsInRangeAndSpreadIsReasonable() {
        int workers = 8;
        int[] counts = new int[workers];
        Random r = new Random(42);
        for (int i = 0; i < 10000; i++) {
            FiveTuple x = new FiveTuple(0xC0A80000L | r.nextInt(65536),
                                        0x8EFA0000L | r.nextInt(65536),
                                        1024 + r.nextInt(60000), 443, (byte) 6);
            int w = FlowAffinity.workerFor(x, workers);
            assertTrue(w >= 0 && w < workers);
            counts[w]++;
        }
        for (int c : counts) {
            assertTrue("uneven spread: " + c, c > 900 && c < 1600);
        }
    }

    @Test
    public void multiThreadResultIsTheSameEveryRun() throws Exception {
        assumeTrue(new File("test_dpi.pcap").exists());

        for (int run = 0; run < 20; run++) {
            File out = File.createTempFile("affinity", ".pcap");
            out.deleteOnExit();

            MultiThreadedDPIEngine engine =
                new MultiThreadedDPIEngine("test_dpi.pcap", out.getAbsolutePath(), 8);
            engine.addBlockRule("app", "YouTube");
            assertTrue(engine.process());

            PcapReader reader = new PcapReader();
            assertTrue(reader.open(out.getAbsolutePath()));
            RawPacket raw = new RawPacket();
            int count = 0;
            while (reader.readNextPacket(raw)) count++;
            reader.close();

            assertEquals("run " + run, 75, count);   // 77 minus ClientHello and DNS lookup
        }
    }
}
