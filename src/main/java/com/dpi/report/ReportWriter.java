package com.dpi.report;

import com.dpi.types.AppType;
import com.dpi.types.Connection;
import com.dpi.types.DPIStats;
import com.dpi.types.FiveTuple;
import com.dpi.util.IpUtils;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class ReportWriter {

    private ReportWriter() {
    }

    private static boolean isJson(String path) {
        return path.toLowerCase(Locale.ROOT).endsWith(".json");
    }

    private static boolean isCsv(String path) {
        return path.toLowerCase(Locale.ROOT).endsWith(".csv");
    }

    // Called before processing, so a typo does not cost a whole run
    public static void checkPath(String path) {
        if (!isJson(path) && !isCsv(path)) {
            throw new IllegalArgumentException("--report file must end in .json or .csv, got: " + path);
        }
    }

    public static void write(String path, ReportInfo info, DPIStats stats,
                             Map<FiveTuple, Connection> flows) throws IOException {
        checkPath(path);
        String text = isJson(path) ? toJson(info, stats, flows) : toCsv(flows);
        Files.write(Paths.get(path), text.getBytes(StandardCharsets.UTF_8));
    }

    // ---- JSON ----

    public static String toJson(ReportInfo info, DPIStats stats, Map<FiveTuple, Connection> flows) {
        List<Map.Entry<FiveTuple, Connection>> rows = sortedRows(flows);

        Map<String, Integer> perApp = new HashMap<>();
        for (Map.Entry<FiveTuple, Connection> row : rows) {
            perApp.merge(appName(row.getValue()), 1, Integer::sum);
        }
        List<Map.Entry<String, Integer>> apps = new ArrayList<>(perApp.entrySet());
        apps.sort((a, b) -> {
            int c = Integer.compare(b.getValue(), a.getValue());
            return c != 0 ? c : a.getKey().compareTo(b.getKey());
        });

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"input\": ").append(quote(info.input)).append(",\n");
        sb.append("  \"output\": ").append(quote(info.output)).append(",\n");
        sb.append("  \"engine\": ").append(quote(info.engine)).append(",\n");
        sb.append("  \"threads\": ").append(info.threads).append(",\n");

        sb.append("  \"rules\": [");
        for (int i = 0; i < info.rules.size(); i++) {
            String[] r = info.rules.get(i);
            if (i > 0) sb.append(", ");
            sb.append("{\"type\": ").append(quote(r[0])).append(", \"value\": ").append(quote(r[1])).append("}");
        }
        sb.append("],\n");

        sb.append("  \"stats\": {\n");
        sb.append("    \"totalPackets\": ").append(stats.getTotalPackets()).append(",\n");
        sb.append("    \"totalBytes\": ").append(stats.getTotalBytes()).append(",\n");
        sb.append("    \"tcpPackets\": ").append(stats.getTcpPackets()).append(",\n");
        sb.append("    \"udpPackets\": ").append(stats.getUdpPackets()).append(",\n");
        sb.append("    \"forwardedPackets\": ").append(stats.getForwardedPackets()).append(",\n");
        sb.append("    \"droppedPackets\": ").append(stats.getDroppedPackets()).append("\n");
        sb.append("  },\n");

        sb.append("  \"apps\": [");
        for (int i = 0; i < apps.size(); i++) {
            sb.append(i == 0 ? "\n" : ",\n");
            sb.append("    {\"app\": ").append(quote(apps.get(i).getKey()))
              .append(", \"flows\": ").append(apps.get(i).getValue()).append("}");
        }
        sb.append(apps.isEmpty() ? "],\n" : "\n  ],\n");

        sb.append("  \"flows\": [");
        for (int i = 0; i < rows.size(); i++) {
            FiveTuple t = rows.get(i).getKey();
            Connection c = rows.get(i).getValue();
            sb.append(i == 0 ? "\n" : ",\n");
            sb.append("    {\"srcIp\": ").append(quote(IpUtils.toDotted(t.getSrcIp())));
            sb.append(", \"srcPort\": ").append(t.getSrcPort());
            sb.append(", \"dstIp\": ").append(quote(IpUtils.toDotted(t.getDstIp())));
            sb.append(", \"dstPort\": ").append(t.getDstPort());
            sb.append(", \"protocol\": ").append(quote(protocolName(t)));
            sb.append(", \"app\": ").append(quote(appName(c)));
            sb.append(", \"sni\": ").append(quote(c.getSni()));
            sb.append(", \"packetsIn\": ").append(c.getPacketsIn());
            sb.append(", \"packetsOut\": ").append(c.getPacketsOut());
            sb.append(", \"bytesIn\": ").append(c.getBytesIn());
            sb.append(", \"bytesOut\": ").append(c.getBytesOut());
            sb.append("}");
        }
        sb.append(rows.isEmpty() ? "]\n" : "\n  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    // ---- CSV ----

    public static String toCsv(Map<FiveTuple, Connection> flows) {
        StringBuilder sb = new StringBuilder();
        sb.append("src_ip,src_port,dst_ip,dst_port,protocol,app");
        sb.append(",sni");
        sb.append(",packets_in");
        sb.append(",packets_out");
        sb.append(",bytes_in");
        sb.append(",bytes_out");
        sb.append("\n");
        for (Map.Entry<FiveTuple, Connection> row : sortedRows(flows)) {
            FiveTuple t = row.getKey();
            Connection c = row.getValue();
            sb.append(csv(IpUtils.toDotted(t.getSrcIp()))).append(',');
            sb.append(t.getSrcPort()).append(',');
            sb.append(csv(IpUtils.toDotted(t.getDstIp()))).append(',');
            sb.append(t.getDstPort()).append(',');
            sb.append(protocolName(t)).append(',');
            sb.append(csv(appName(c)));
            sb.append(',').append(csv(c.getSni()));
            sb.append(',').append(c.getPacketsIn());
            sb.append(',').append(c.getPacketsOut());
            sb.append(',').append(c.getBytesIn());
            sb.append(',').append(c.getBytesOut());
            sb.append("\n");
        }
        return sb.toString();
    }

    // ---- helpers ----

    static String protocolName(FiveTuple t) {
        int p = t.getProtocol() & 0xFF;
        if (p == 6) return "TCP";
        if (p == 17) return "UDP";
        if (p == 1) return "ICMP";
        return String.valueOf(p);
    }

    static String appName(Connection c) {
        AppType app = c.getAppType();
        return app == null ? "Unknown" : AppType.toDisplayString(app);
    }

    private static List<Map.Entry<FiveTuple, Connection>> sortedRows(Map<FiveTuple, Connection> flows) {
        List<Map.Entry<FiveTuple, Connection>> rows = new ArrayList<>(flows.entrySet());
        rows.sort((a, b) -> {
            FiveTuple x = a.getKey();
            FiveTuple y = b.getKey();
            int c = Long.compare(x.getSrcIp(), y.getSrcIp());
            if (c == 0) c = Long.compare(x.getSrcPort(), y.getSrcPort());
            if (c == 0) c = Long.compare(x.getDstIp(), y.getDstIp());
            if (c == 0) c = Long.compare(x.getDstPort(), y.getDstPort());
            if (c == 0) c = Long.compare(x.getProtocol() & 0xFF, y.getProtocol() & 0xFF);
            return c;
        });
        return rows;
    }

    public static String quote(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (ch < 0x20) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
            }
        }
        return sb.append('"').toString();
    }

    static String csv(String s) {
        if (s == null) return "";
        if (s.indexOf(',') < 0 && s.indexOf('"') < 0 && s.indexOf('\n') < 0 && s.indexOf('\r') < 0) {
            return s;
        }
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }
}
