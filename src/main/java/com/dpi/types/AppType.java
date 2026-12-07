package com.dpi.types;

import com.dpi.util.DomainUtils;

public enum AppType {
    UNKNOWN(0), HTTP(1), HTTPS(2), DNS(3), TLS(4), QUIC(5),
    GOOGLE(6), FACEBOOK(7), YOUTUBE(8), TWITTER(9), INSTAGRAM(10), NETFLIX(11),
    AMAZON(12), MICROSOFT(13), APPLE(14), WHATSAPP(15), TELEGRAM(16), TIKTOK(17),
    SPOTIFY(18), ZOOM(19), DISCORD(20), GITHUB(21), CLOUDFLARE(22);

    private final int value;
    AppType(int value) { this.value = value; }
    public int getValue() { return value; }

    public static String toDisplayString(AppType type) {
        switch (type) {
            case UNKNOWN: return "Unknown";
            case HTTP: return "HTTP";
            case HTTPS: return "HTTPS";
            case DNS: return "DNS";
            case TLS: return "TLS";
            case QUIC: return "QUIC";
            case GOOGLE: return "Google";
            case FACEBOOK: return "Facebook";
            case YOUTUBE: return "YouTube";
            case TWITTER: return "Twitter/X";
            case INSTAGRAM: return "Instagram";
            case NETFLIX: return "Netflix";
            case AMAZON: return "Amazon";
            case MICROSOFT: return "Microsoft";
            case APPLE: return "Apple";
            case WHATSAPP: return "WhatsApp";
            case TELEGRAM: return "Telegram";
            case TIKTOK: return "TikTok";
            case SPOTIFY: return "Spotify";
            case ZOOM: return "Zoom";
            case DISCORD: return "Discord";
            case GITHUB: return "GitHub";
            case CLOUDFLARE: return "Cloudflare";
            default: return "Unknown";
        }
    }

    // Used by --block-app: case-insensitive, accepts "Twitter/X"
    public static AppType fromName(String name) {
        if (name == null || name.trim().isEmpty()) {
            throw new IllegalArgumentException("App name is missing");
        }
        String key = name.trim().toUpperCase(java.util.Locale.ROOT)
                         .replace("/X", "").replace(" ", "");
        for (AppType t : values()) {
            if (t.name().equals(key)) return t;
        }
        StringBuilder valid = new StringBuilder();
        for (AppType t : values()) {
            if (valid.length() > 0) valid.append(", ");
            valid.append(t.name().toLowerCase(java.util.Locale.ROOT));
        }
        throw new IllegalArgumentException("Unknown app '" + name + "'. Valid apps: " + valid);
    }

    // DNS lookups: use the app if the name matches one, otherwise plain DNS
    public static AppType fromDnsName(String name) {
        AppType t = fromSni(name);
        return (t == HTTPS || t == UNKNOWN) ? DNS : t;
    }

    // First match wins, so specific names go before general ones
    private static final java.util.LinkedHashMap<String, AppType> SUFFIX_RULES = buildSuffixRules();

    private static java.util.LinkedHashMap<String, AppType> buildSuffixRules() {
        java.util.LinkedHashMap<String, AppType> m = new java.util.LinkedHashMap<>();
        addRules(m, YOUTUBE, "youtube.googleapis.com", "youtube.com", "youtu.be",
                 "ytimg.com", "googlevideo.com", "youtube-nocookie.com");
        addRules(m, FACEBOOK, "facebook.com", "fbcdn.net", "fb.com");
        addRules(m, GOOGLE, "google.com", "googleapis.com", "gstatic.com",
                 "googleusercontent.com", "gmail.com");
        addRules(m, NETFLIX, "netflix.com", "nflxvideo.net", "nflximg.net");
        addRules(m, AMAZON, "amazon.com", "amazon.in", "amazonaws.com", "media-amazon.com");
        addRules(m, MICROSOFT, "microsoft.com", "microsoftonline.com", "outlook.com",
                 "live.com", "office.com");
        addRules(m, APPLE, "apple.com", "icloud.com", "mzstatic.com");
        addRules(m, INSTAGRAM, "instagram.com", "cdninstagram.com");
        addRules(m, TWITTER, "twitter.com", "x.com", "twimg.com", "t.co");
        addRules(m, TELEGRAM, "telegram.org", "t.me");
        addRules(m, TIKTOK, "tiktok.com", "tiktokcdn.com", "bytedance.com", "byteoversea.com");
        addRules(m, SPOTIFY, "spotify.com", "scdn.co");
        addRules(m, ZOOM, "zoom.us", "zoom.com");
        addRules(m, DISCORD, "discord.com", "discordapp.com", "discord.gg");
        addRules(m, GITHUB, "github.com", "githubusercontent.com", "github.io");
        addRules(m, CLOUDFLARE, "cloudflare.com");
        addRules(m, WHATSAPP, "whatsapp.com", "whatsapp.net");
        return m;
    }

    private static void addRules(java.util.Map<String, AppType> m, AppType app, String... domains) {
        for (String d : domains) {
            m.put(d, app);
        }
    }

    public static AppType fromSni(String sni) {
        String name = DomainUtils.normalize(sni);
        if (name.isEmpty()) return UNKNOWN;
        for (java.util.Map.Entry<String, AppType> e : SUFFIX_RULES.entrySet()) {
            if (DomainUtils.matches(name, e.getKey())) return e.getValue();
        }
        return HTTPS;
    }
}
