package com.dpi;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import com.dpi.engine.DPIEngine;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.RawPacket;
import java.io.File;
import org.junit.Test;

public class AppLabelTest {

    private int packetsLeftAfterBlocking(String app) throws Exception {
        assumeTrue(new File("test_dpi.pcap").exists());

        File out = File.createTempFile("label_out", ".pcap");
        out.deleteOnExit();

        DPIEngine engine = new DPIEngine("test_dpi.pcap", out.getAbsolutePath());
        engine.addBlockRule("app", app);
        assertTrue(engine.process());

        PcapReader reader = new PcapReader();
        assertTrue(reader.open(out.getAbsolutePath()));
        RawPacket raw = new RawPacket();
        int count = 0;
        while (reader.readNextPacket(raw)) count++;
        reader.close();
        return count;
    }

    @Test
    public void httpRequestsAreLabelledHttp() throws Exception {
        // example.com and httpbin.org: one GET request each is dropped
        assertEquals(75, packetsLeftAfterBlocking("HTTP"));
    }

    @Test
    public void blockingAnAppAlsoDropsItsDnsLookup() throws Exception {
        // twitter.com ClientHello + the DNS lookup for api.twitter.com
        assertEquals(75, packetsLeftAfterBlocking("Twitter"));
    }
}
