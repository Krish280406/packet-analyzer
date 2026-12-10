package com.dpi;

import com.dpi.pcap.PcapWriter;
import java.io.File;
import java.nio.charset.StandardCharsets;

/** Small captures built in memory. Each flow is: SYN, one payload packet, then `extra` data packets. */
public class TestCaptures {

    private static final byte[] DATA = {0x17, 3, 3, 1, 2, 3, 4, 5};
    private static final byte[] HTTP =
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    // 10.1.0.1 -> YouTube (TLS), 10.1.0.2 -> example.org (TLS), 10.1.0.3 -> plain HTTP
    public static File threeFlows(int extra) throws Exception {
        File f = File.createTempFile("three_flows", ".pcap");
        f.deleteOnExit();
        PcapWriter w = new PcapWriter();
        w.open(f.getAbsolutePath());
        flow(w, "10.1.0.1", 40001, "142.250.0.1", 443, TestPackets.clientHello("www.youtube.com"), extra);
        flow(w, "10.1.0.2", 40002, "93.184.216.34", 443, TestPackets.clientHello("example.org"), extra);
        flow(w, "10.1.0.3", 40003, "93.184.216.35", 80, HTTP, extra);
        w.close();
        return f;
    }

    private static void flow(PcapWriter w, String client, int port, String server, int serverPort,
                             byte[] first, int extra) throws Exception {
        w.writePacket(TestPackets.tcpPacket(client, server, port, serverPort, 0x02, new byte[0]));
        w.writePacket(TestPackets.tcpPacket(client, server, port, serverPort, 0x18, first));
        for (int k = 0; k < extra; k++) {
            w.writePacket(TestPackets.tcpPacket(client, server, port, serverPort, 0x18, DATA));
        }
    }
}
