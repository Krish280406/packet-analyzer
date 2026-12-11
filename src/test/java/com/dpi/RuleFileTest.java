package com.dpi;

import static org.junit.Assert.*;

import com.dpi.cli.DpiCli;
import com.dpi.cli.RuleFile;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.Test;

public class RuleFileTest {

    private List<String> parse(String... lines) {
        List<String> got = new ArrayList<>();
        RuleFile.applyLines(Arrays.asList(lines), "rules.txt", (t, v) -> got.add(t + "=" + v));
        return got;
    }

    private String errorOf(String... lines) {
        try {
            parse(lines);
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
        fail("expected an IllegalArgumentException");
        return null;
    }

    private File rulesFile(String text) throws Exception {
        File f = File.createTempFile("rules", ".txt");
        f.deleteOnExit();
        Files.write(f.toPath(), text.getBytes(StandardCharsets.UTF_8));
        return f;
    }

    private int run(ByteArrayOutputStream err, String... args) {
        return DpiCli.run(args, new PrintStream(new ByteArrayOutputStream()), new PrintStream(err));
    }

    @Test
    public void readsBlockLinesAndSkipsCommentsAndBlankLines() {
        List<String> got = parse("# my rules", "", "block app YouTube", "  BLOCK  IP   10.0.0.9  ",
                                 "block domain facebook.com");
        assertEquals(Arrays.asList("app=YouTube", "ip=10.0.0.9", "domain=facebook.com"), got);
    }

    @Test
    public void trailingCommentsAreIgnored() {
        assertEquals(Arrays.asList("app=YouTube"), parse("block app YouTube   # videos"));
    }

    @Test
    public void unknownActionHasLineNumber() {
        String msg = errorOf("block app YouTube", "", "allow app YouTube");
        assertTrue(msg, msg.contains("rules.txt line 3"));
        assertTrue(msg, msg.contains("'allow'"));
    }

    @Test
    public void unknownRuleTypeHasLineNumber() {
        String msg = errorOf("block port 80");
        assertTrue(msg, msg.contains("line 1"));
        assertTrue(msg, msg.contains("ip, app or domain"));
    }

    @Test
    public void missingValueHasLineNumber() {
        String msg = errorOf("# comment", "block ip");
        assertTrue(msg, msg.contains("line 2"));
        assertTrue(msg, msg.contains("missing value"));
    }

    @Test
    public void rejectedValueGetsALineNumber() {
        try {
            RuleFile.applyLines(Arrays.asList("block app YouTube", "block app bad"), "rules.txt", (t, v) -> {
                if (v.equals("bad")) throw new IllegalArgumentException("bad value");
            });
            fail("expected an error");
        } catch (IllegalArgumentException e) {
            assertEquals("rules.txt line 2: bad value", e.getMessage());
        }
    }

    @Test
    public void missingFileIsAnError() {
        try {
            RuleFile.apply("no/such/rules.txt", (t, v) -> { });
            fail("expected an error");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("cannot read rules file"));
        }
    }

    @Test
    public void rulesFileWorksInBothEngines() throws Exception {
        // YouTube flow: hello + 3 data dropped (4). 10.1.0.3 flow: all 5 packets dropped. 15 packets in total.
        File in = TestCaptures.threeFlows(3);
        File rules = rulesFile("block app YouTube\nblock ip 10.1.0.3\n");

        for (String[] extra : new String[][] {{}, {"--threads", "4"}}) {
            File rep = File.createTempFile("rules_report", ".json");
            rep.deleteOnExit();
            List<String> args = new ArrayList<>(Arrays.asList(
                in.getAbsolutePath(), File.createTempFile("rules_out", ".pcap").getAbsolutePath(),
                "--rules", rules.getAbsolutePath(), "--report", rep.getAbsolutePath()));
            args.addAll(Arrays.asList(extra));

            ByteArrayOutputStream err = new ByteArrayOutputStream();
            assertEquals(err.toString(), 0, run(err, args.toArray(new String[0])));

            String json = new String(Files.readAllBytes(rep.toPath()), StandardCharsets.UTF_8);
            assertTrue(json, json.contains("\"droppedPackets\": 9"));
            assertTrue(json, json.contains("\"forwardedPackets\": 6"));
        }
    }

    @Test
    public void commandLineAndFileRulesAreBothInTheReport() throws Exception {
        File in = TestCaptures.threeFlows(3);
        File rules = rulesFile("block ip 10.1.0.3\n");
        File rep = File.createTempFile("both_report", ".json");
        rep.deleteOnExit();

        ByteArrayOutputStream err = new ByteArrayOutputStream();
        assertEquals(err.toString(), 0, run(err, in.getAbsolutePath(),
            File.createTempFile("both_out", ".pcap").getAbsolutePath(),
            "--block-app", "YouTube", "--rules", rules.getAbsolutePath(), "--report", rep.getAbsolutePath()));

        String json = new String(Files.readAllBytes(rep.toPath()), StandardCharsets.UTF_8);
        assertTrue(json.contains("{\"type\": \"app\", \"value\": \"YouTube\"}"));
        assertTrue(json.contains("{\"type\": \"ip\", \"value\": \"10.1.0.3\"}"));
    }

    @Test
    public void badAppNameInTheFileStopsTheRunWithExitCode2() throws Exception {
        File in = TestCaptures.threeFlows(1);
        File rules = rulesFile("block app YouTube\nblock app NoSuchApp\n");

        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = run(err, in.getAbsolutePath(),
                       File.createTempFile("bad_out", ".pcap").getAbsolutePath(),
                       "--rules", rules.getAbsolutePath());
        assertEquals(2, code);
        assertTrue(err.toString(), err.toString().contains("line 2"));
    }
}
