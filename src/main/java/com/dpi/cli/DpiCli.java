package com.dpi.cli;

import com.dpi.engine.DPIEngine;
import com.dpi.engine.MultiThreadedDPIEngine;
import com.dpi.report.ReportInfo;
import com.dpi.report.ReportWriter;
import com.dpi.types.Connection;
import com.dpi.types.DPIStats;
import com.dpi.types.FiveTuple;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Supplier;

/** One command line for both engines. */
public class DpiCli {

    private interface Task {
        boolean run() throws Exception;
    }

    // The two engines have no common interface, so hold what the CLI needs from either
    private static class Job {
        BiConsumer<String, String> addRule;
        Task process;
        Supplier<DPIStats> stats;
        Supplier<Map<FiveTuple, Connection>> flows;
    }

    static final String USAGE =
        "Usage: java -jar packet-analyzer.jar <input.pcap> <output.pcap> [options]\n"
        + "\n"
        + "Options:\n"
        + "  --threads N           use the multi-thread engine with N workers (default: single thread)\n"
        + "  --block-ip IP         drop every packet sent from this source IP\n"
        + "  --block-app NAME      drop every flow of this application (for example YouTube)\n"
        + "  --block-domain NAME   drop flows to this domain and its subdomains\n"
        + "  --rules FILE          read rules from a file, one per line: block ip|app|domain VALUE\n"
        + "  --report FILE         write a report of the run (FILE ends in .json or .csv)\n"
        + "  --help                show this text";

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    // Returns the exit code: 0 ok, 1 processing failed, 2 bad command line
    public static int run(String[] args, PrintStream out, PrintStream err) {
        try {
            return execute(args, out, err);
        } catch (IllegalArgumentException e) {
            err.println("Error: " + e.getMessage());
            return 2;
        } catch (Exception e) {
            err.println("Error: " + e);
            return 1;
        }
    }

    private static int execute(String[] args, PrintStream out, PrintStream err) throws Exception {
        List<String> files = new ArrayList<>();
        List<String[]> cliRules = new ArrayList<>();
        Integer threads = null;
        String report = null;
        List<String> ruleFiles = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--help":
                case "-h":
                    out.println(USAGE);
                    return 0;
                case "--threads":
                    threads = parseThreads(value(args, ++i, a));
                    break;
                case "--block-ip":
                    cliRules.add(new String[] {"ip", value(args, ++i, a)});
                    break;
                case "--block-app":
                    cliRules.add(new String[] {"app", value(args, ++i, a)});
                    break;
                case "--block-domain":
                    cliRules.add(new String[] {"domain", value(args, ++i, a)});
                    break;
                case "--rules":
                    ruleFiles.add(value(args, ++i, a));
                    break;
                case "--report":
                    report = value(args, ++i, a);
                    break;
                default:
                    if (a.startsWith("--")) {
                        throw new IllegalArgumentException("unknown option " + a + " (try --help)");
                    }
                    files.add(a);
            }
        }

        if (files.size() != 2) {
            throw new IllegalArgumentException(
                "expected <input.pcap> <output.pcap>, but got " + files.size() + " file name(s) (try --help)");
        }
        String input = files.get(0);
        String output = files.get(1);
        if (report != null) {
            ReportWriter.checkPath(report);
        }

        final Job job = new Job();
        if (threads == null) {
            DPIEngine e = new DPIEngine(input, output);
            job.addRule = e::addBlockRule;
            job.process = e::process;
            job.stats = e::getStats;
            job.flows = e::getFlows;
        } else {
            MultiThreadedDPIEngine e = new MultiThreadedDPIEngine(input, output, threads);
            job.addRule = e::addBlockRule;
            job.process = e::process;
            job.stats = e::getStats;
            job.flows = e::getFlows;
        }

        // every rule goes through here, so the report lists exactly what was applied
        final List<String[]> applied = new ArrayList<>();
        BiConsumer<String, String> addRule = (type, value) -> {
            job.addRule.accept(type, value);
            applied.add(new String[] {type, value});
        };
        for (String[] r : cliRules) {
            addRule.accept(r[0], r[1]);
        }

        for (String file : ruleFiles) {
            int n = RuleFile.apply(file, addRule);
            out.println("Loaded " + n + " rule(s) from " + file);
        }

        if (!job.process.run()) {
            err.println("Error: processing failed, see the messages above");
            return 1;
        }

        if (report != null) {
            ReportInfo info = new ReportInfo(input, output, threads == null ? "single" : "multi",
                                             threads == null ? 1 : threads, applied);
            ReportWriter.write(report, info, job.stats.get(), job.flows.get());
            out.println("Report written to " + report);
        }
        return 0;
    }

    private static String value(String[] args, int i, String option) {
        if (i >= args.length) {
            throw new IllegalArgumentException(option + " needs a value");
        }
        return args[i];
    }

    private static int parseThreads(String text) {
        try {
            int n = Integer.parseInt(text);
            if (n < 1) {
                throw new IllegalArgumentException("--threads must be at least 1, got " + n);
            }
            return n;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("--threads needs a whole number, got '" + text + "'");
        }
    }
}
