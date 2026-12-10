package com.dpi;

import static org.junit.Assert.*;

import com.dpi.cli.DpiCli;
import com.dpi.report.ReportWriter;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import org.junit.Test;

public class ReportTest {

    private File temp(String suffix) throws Exception {
        File f = File.createTempFile("report_test", suffix);
        f.deleteOnExit();
        return f;
    }

    private String read(File f) throws Exception {
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }

    private int count(String text, String part) {
        int n = 0;
        int i = 0;
        while ((i = text.indexOf(part, i)) >= 0) {
            n++;
            i += part.length();
        }
        return n;
    }

    private int run(ByteArrayOutputStream out, ByteArrayOutputStream err, String... args) {
        return DpiCli.run(args, new PrintStream(out), new PrintStream(err));
    }

    private String json(String... extraArgs) throws Exception {
        File in = TestCaptures.threeFlows(3);     // 15 packets
        File out = temp(".pcap");
        File rep = temp(".json");
        String[] args = new String[extraArgs.length + 4];
        args[0] = in.getAbsolutePath();
        args[1] = out.getAbsolutePath();
        args[2] = "--report";
        args[3] = rep.getAbsolutePath();
        System.arraycopy(extraArgs, 0, args, 4, extraArgs.length);
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        assertEquals(err.toString(), 0, run(new ByteArrayOutputStream(), err, args));
        return read(rep);
    }

    @Test
    public void jsonReportHasSettingsStatsRulesAndFlows() throws Exception {
        String json = json("--block-app", "YouTube");
        assertTrue(json.contains("\"engine\": \"single\""));
        assertTrue(json.contains("\"threads\": 1"));
        assertTrue(json.contains("{\"type\": \"app\", \"value\": \"YouTube\"}"));
        assertTrue(json.contains("\"totalPackets\": 15"));
        assertTrue(json.contains("\"droppedPackets\": 4"));
        assertTrue(json.contains("\"forwardedPackets\": 11"));
        assertTrue(json.contains("{\"app\": \"YouTube\", \"flows\": 1}"));
        assertEquals(3, count(json, "\"srcIp\""));
        assertTrue(json.contains("\"srcIp\": \"10.1.0.1\", \"srcPort\": 40001, "
            + "\"dstIp\": \"142.250.0.1\", \"dstPort\": 443, \"protocol\": \"TCP\", \"app\": \"YouTube\""));
    }

    @Test
    public void csvReportHasOneRowPerFlow() throws Exception {
        File in = TestCaptures.threeFlows(3);
        File rep = temp(".csv");
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        assertEquals(err.toString(), 0, run(new ByteArrayOutputStream(), err,
            in.getAbsolutePath(), temp(".pcap").getAbsolutePath(), "--report", rep.getAbsolutePath()));

        String[] lines = read(rep).split("\n");
        assertEquals(4, lines.length);                        // header + 3 flows
        assertTrue(lines[0].startsWith("src_ip,src_port,dst_ip,dst_port,protocol,app"));
        assertTrue(lines[1].startsWith("10.1.0.1,40001,142.250.0.1,443,TCP,YouTube"));
        assertTrue(lines[3].startsWith("10.1.0.3,40003,93.184.216.35,80,TCP,"));
    }

    @Test
    public void multiThreadReportHasTheSameCounts() throws Exception {
        String json = json("--threads", "4", "--block-app", "YouTube");
        assertTrue(json.contains("\"engine\": \"multi\""));
        assertTrue(json.contains("\"threads\": 4"));
        assertTrue(json.contains("\"totalPackets\": 15"));
        assertTrue(json.contains("\"droppedPackets\": 4"));
    }

    @Test
    public void multiThreadReportListsTheFlows() throws Exception {
        assertEquals(3, count(json("--threads", "4"), "\"srcIp\""));
    }

    @Test
    public void reportFileNeedsJsonOrCsvExtension() throws Exception {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = run(new ByteArrayOutputStream(), err, "in.pcap", "out.pcap", "--report", "result.txt");
        assertEquals(2, code);
        assertTrue(err.toString().contains(".json or .csv"));
    }

    @Test
    public void unknownOptionIsAnError() throws Exception {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        assertEquals(2, run(new ByteArrayOutputStream(), err, "in.pcap", "out.pcap", "--bogus"));
        assertTrue(err.toString().contains("--bogus"));
    }

    @Test
    public void helpPrintsUsage() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertEquals(0, run(out, new ByteArrayOutputStream(), "--help"));
        assertTrue(out.toString().contains("Usage:"));
        assertTrue(out.toString().contains("--report"));
    }

    @Test
    public void quoteEscapesSpecialCharacters() {
        assertEquals("\"a\\\"b\\\\c\\nd\"", ReportWriter.quote("a\"b\\c\nd"));
        assertEquals("null", ReportWriter.quote(null));
    }
}
