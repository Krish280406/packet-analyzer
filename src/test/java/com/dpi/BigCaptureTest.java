package com.dpi;

import static org.junit.Assert.*;

import com.dpi.engine.DPIEngine;
import com.dpi.engine.MultiThreadedDPIEngine;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;
import java.io.File;
import org.junit.Test;

public class BigCaptureTest {

    private static final int FLOWS = 1500;
    private static final int DATA_PACKETS = 3;
    // per flow: SYN and ACK stay, ClientHello and 3 data packets are dropped
    private static final int EXPECTED_LEFT = FLOWS * 2;

    // packets of one flow are next to each other, the worst case for a race
    private File buildCapture() throws Exception {
        File f = File.createTempFile("big_in", ".pcap");
        f.deleteOnExit();

        PcapWriter w = new PcapWriter();
        w.open(f.getAbsolutePath());
        byte[] hello = TestPackets.clientHello("www.youtube.com");
        byte[] data = new byte[60];
        data[0] = 0x17;
        data[1] = 3;
        data[2] = 3;

        for (int i = 0; i < FLOWS; i++) {
            String client = "10.0." + (i / 250) + "." + (i % 250 + 1);
            int port = 40000 + i;
            w.writePacket(TestPackets.tcpPacket(client, "142.250.0.1", port, 443, 0x02, new byte[0]));
            w.writePacket(TestPackets.tcpPacket(client, "142.250.0.1", port, 443, 0x10, new byte[0]));
            w.writePacket(TestPackets.tcpPacket(client, "142.250.0.1", port, 443, 0x18, hello));
            for (int k = 0; k < DATA_PACKETS; k++) {
                w.writePacket(TestPackets.tcpPacket(client, "142.250.0.1", port, 443, 0x18, data));
            }
        }
        w.close();
        return f;
    }

    private int countPackets(File f) throws Exception {
        PcapReader reader = new PcapReader();
        assertTrue(reader.open(f.getAbsolutePath()));
        RawPacket raw = new RawPacket();
        int count = 0;
        while (reader.readNextPacket(raw)) count++;
        reader.close();
        return count;
    }

    private int runSingle(File in) throws Exception {
        File out = File.createTempFile("big_single", ".pcap");
        out.deleteOnExit();
        DPIEngine engine = new DPIEngine(in.getAbsolutePath(), out.getAbsolutePath());
        engine.addBlockRule("app", "YouTube");
        assertTrue(engine.process());
        return countPackets(out);
    }

    private int runMulti(File in, int threads) throws Exception {
        File out = File.createTempFile("big_multi", ".pcap");
        out.deleteOnExit();
        MultiThreadedDPIEngine engine =
            new MultiThreadedDPIEngine(in.getAbsolutePath(), out.getAbsolutePath(), threads);
        engine.addBlockRule("app", "YouTube");
        assertTrue(engine.process());
        return countPackets(out);
    }

    @Test
    public void singleThreadDropsHelloAndDataOfEveryYouTubeFlow() throws Exception {
        assertEquals(EXPECTED_LEFT, runSingle(buildCapture()));
    }

    @Test
    public void multiThreadMatchesSingleThreadEveryTime() throws Exception {
        File in = buildCapture();
        for (int run = 0; run < 10; run++) {
            assertEquals("8 threads, run " + run, EXPECTED_LEFT, runMulti(in, 8));
            assertEquals("3 threads, run " + run, EXPECTED_LEFT, runMulti(in, 3));
        }
    }
}
