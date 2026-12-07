package com.dpi.util;

import java.util.Locale;

public class DomainUtils {

    // lowercase, trimmed, no trailing dot ("WWW.YouTube.com." -> "www.youtube.com")
    public static String normalize(String name) {
        if (name == null) return "";
        String n = name.trim().toLowerCase(Locale.ROOT);
        while (n.endsWith(".")) {
            n = n.substring(0, n.length() - 1);
        }
        return n;
    }

    // true if name is the domain itself or one of its subdomains
    public static boolean matches(String name, String domain) {
        String n = normalize(name);
        String d = normalize(domain);
        if (d.startsWith("*.")) d = d.substring(2);
        if (d.startsWith(".")) d = d.substring(1);
        if (n.isEmpty() || d.isEmpty()) return false;
        return n.equals(d) || n.endsWith("." + d);
    }
}
