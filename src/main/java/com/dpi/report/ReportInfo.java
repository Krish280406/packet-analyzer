package com.dpi.report;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** What was run, for the top of a report. */
public class ReportInfo {
    public final String input;
    public final String output;
    public final String engine;
    public final int threads;
    public final List<String[]> rules;

    public ReportInfo(String input, String output, String engine, int threads, List<String[]> rules) {
        this.input = input;
        this.output = output;
        this.engine = engine;
        this.threads = threads;
        this.rules = Collections.unmodifiableList(new ArrayList<>(rules));
    }
}
