package com.dpi.cli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;

/** Reads lines of the form: block ip|app|domain VALUE */
public class RuleFile {

    private RuleFile() {
    }

    // Returns how many rules were applied
    public static int apply(String path, BiConsumer<String, String> addRule) {
        List<String> lines;
        try {
            lines = Files.readAllLines(Paths.get(path), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot read rules file '" + path + "'");
        }
        return applyLines(lines, path, addRule);
    }

    public static int applyLines(List<String> lines, String name, BiConsumer<String, String> addRule) {
        int count = 0;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int hash = line.indexOf('#');
            if (hash >= 0) {
                line = line.substring(0, hash);
            }
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }

            String where = name + " line " + (i + 1) + ": ";
            String[] parts = line.split("\\s+", 3);

            if (!parts[0].equalsIgnoreCase("block")) {
                throw new IllegalArgumentException(
                    where + "unknown action '" + parts[0] + "', only 'block' is supported");
            }
            if (parts.length < 2) {
                throw new IllegalArgumentException(where + "expected 'block ip|app|domain VALUE'");
            }
            String type = parts[1].toLowerCase(Locale.ROOT);
            if (!type.equals("ip") && !type.equals("app") && !type.equals("domain")) {
                throw new IllegalArgumentException(
                    where + "unknown rule type '" + parts[1] + "', use ip, app or domain");
            }
            if (parts.length < 3 || parts[2].trim().isEmpty()) {
                throw new IllegalArgumentException(where + "missing value after 'block " + type + "'");
            }

            try {
                addRule.accept(type, parts[2].trim());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(where + e.getMessage());
            }
            count++;
        }
        return count;
    }
}
