package com.dpi;

import static org.junit.Assert.*;

import com.dpi.engine.DPIEngine;
import com.dpi.engine.MultiThreadedDPIEngine;
import com.dpi.pcap.PcapWriter;
import com.dpi.types.AppType;
import com.dpi.types.Connection;
import com.dpi.types.DPIStats;
import com.dpi.types.FiveTuple;
import com.dpi.util.IpUtils;
import java.io.File;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class FlowClassifierTest {

    private static final byte[] DATA = {0x17, 3, 3, 1, 2, 3, 4, 5};
    private static final byte[] HTTP =
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    // SYN, then the first payload packet, then `extra` data packets
    private void flow(PcapWriter w, String client, int port, String server, int serverPort,
                      byte[] first, int extra) throws Exception {
        w.writePacket(TestPackets.tcpPacket(client, server, port, serverPort, 0x02, new byte[0]));
        w.writePacket(TestPackets.tcpPacket(client, server, port, serverPort, 0x18, first));
        for (int k = 0; k < extra; k++) {
            w.writePacket(TestPackets.tcpPacket(client, server, port, serverPort, 0x18, DATA));
        }
    }

    private File buildCapture(int extra) throws Exception {
        File f = File.createTempFile("classifier_in", ".pcap");
        f.deleteOnExit();
        PcapWriter w = new PcapWriter();
        w.open(f.getAbsolutePath());
        flow(w, "10.1.0.1", 40001, "142.250.0.1", 443, TestPackets.clientHello("www.youtube.com"), extra);
        flow(w, "10.1.0.2", 40002, "93.184.216.34", 443, TestPackets.clientHello("example.org"), extra);
        flow(w, "10.1.0.3", 40003, "93.184.216.35", 80, HTTP, extra);
        w.close();
        return f;
    }

    private DPIEngine runSingle(File in, String app) throws Exception {
        File out = File.createTempFile("classifier_single", ".pcap");
        out.deleteOnExit();
        DPIEngine engine = new DPIEngine(in.getAbsolutePath(), out.getAbsolutePath());
        if (app != null) engine.addBlockRule("app", app);
        assertTrue(engine.process());
        return engine;
    }

    private MultiThreadedDPIEngine runMulti(File in, String app, int threads) throws Exception {
        File out = File.createTempFile("classifier_multi", ".pcap");
        out.deleteOnExit();
        MultiThreadedDPIEngine engine =
            new MultiThreadedDPIEngine(in.getAbsolutePath(), out.getAbsolutePath(), threads);
        if (app != null) engine.addBlockRule("app", app);
        assertTrue(engine.process());
        return engine;
    }

    private AppType label(DPIEngine engine, String client, int port, String server, int serverPort) {
        FiveTuple key = new FiveTuple(IpUtils.toLong(client), IpUtils.toLong(server),
                                      port, serverPort, (byte) 6);
        Connection c = engine.getFlows().get(key);
        assertNotNull("flow not found: " + key, c);
        return c.getAppType();
    }

    private void assertLabels(DPIEngine e) {
        assertEquals(3, e.getFlows().size());
        assertEquals(AppType.YOUTUBE, label(e, "10.1.0.1", 40001, "142.250.0.1", 443));
        assertEquals(AppType.HTTPS, label(e, "10.1.0.2", 40002, "93.184.216.34", 443));
        assertEquals(AppType.HTTP, label(e, "10.1.0.3", 40003, "93.184.216.35", 80));
    }

    @Test
    public void flowsGetTheirLabelFromTheFirstPayloadPacket() throws Exception {
        assertLabels(runSingle(buildCapture(1), null));
    }

    @Test
    public void labelsDoNotChangeWhenMorePacketsArrive() throws Exception {
        assertLabels(runSingle(buildCapture(5), null));
    }

    @Test
    public void blockingYouTubeDropsOnlyThatFlowInSingleThread() throws Exception {
        // YouTube flow: ClientHello + 3 data packets dropped, SYN kept. 3 flows x 5 packets = 15.
        DPIStats s = runSingle(buildCapture(3), "YouTube").getStats();
        assertEquals(15, s.getTotalPackets());
        assertEquals(4, s.getDroppedPackets());
        assertEquals(11, s.getForwardedPackets());
    }

    @Test
    public void blockingYouTubeDropsOnlyThatFlowInMultiThread() throws Exception {
        File in = buildCapture(3);
        for (int run = 0; run < 5; run++) {
            DPIStats s = runMulti(in, "YouTube", 4).getStats();
            assertEquals("run " + run, 15, s.getTotalPackets());
            assertEquals("run " + run, 4, s.getDroppedPackets());
            assertEquals("run " + run, 11, s.getForwardedPackets());
        }
    }
}
