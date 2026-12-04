package com.dpi.util;

public class IpUtils {

    // "192.168.1.50" -> 3232235826 (big-endian, the standard order)
    public static long toLong(String ip) {
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Bad IPv4 address: " + ip);
        }
        long result = 0;
        for (String part : parts) {
            int octet = Integer.parseInt(part);
            if (octet < 0 || octet > 255) {
                throw new IllegalArgumentException("Bad IPv4 address: " + ip);
            }
            result = (result << 8) | octet;
        }
        return result;
    }

    // 3232235826 -> "192.168.1.50"
    public static String toDotted(long ip) {
        return String.format("%d.%d.%d.%d",
            (ip >> 24) & 0xFF,
            (ip >> 16) & 0xFF,
            (ip >> 8) & 0xFF,
            ip & 0xFF);
    }
}
