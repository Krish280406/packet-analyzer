package com.dpi;

import static org.junit.Assert.*;

import com.dpi.engine.RuleManager;
import com.dpi.types.AppType;
import com.dpi.types.FiveTuple;
import java.util.HashMap;
import java.util.Map;
import org.junit.Test;

public class RulesAndTypesTest {

    // old (wrong) little-endian packing, kept to prove it no longer matches
    private static final long IP_LITTLE = 192L | (168L << 8) | (1L << 16) | (50L << 24);
    // standard big-endian packing, used everywhere now
    private static final long IP_BIG = (192L << 24) | (168L << 16) | (1L << 8) | 50L;

    // ---------- RuleManager ----------

    @Test
    public void appRuleBlocksOnlyThatApp() {
        RuleManager rm = new RuleManager();
        rm.addRule("app", "YouTube");
        assertTrue(rm.isBlocked(0, AppType.YOUTUBE, "www.youtube.com"));
        assertFalse(rm.isBlocked(0, AppType.FACEBOOK, "www.facebook.com"));
    }

    @Test
    public void domainRuleMatchesNameAndSubdomainsOnly() {
        RuleManager rm = new RuleManager();
        rm.addRule("domain", "facebook.com");
        assertTrue(rm.isBlocked(0, AppType.FACEBOOK, "www.facebook.com"));
        // Fixed: only the domain itself and its subdomains match.
        assertFalse(rm.isBlocked(0, AppType.HTTPS, "notfacebook.com"));
        assertFalse(rm.isBlocked(0, AppType.GOOGLE, "www.google.com"));
    }

    @Test
    public void ipRuleMatchesBigEndianValue() {
        RuleManager rm = new RuleManager();
        rm.addRule("ip", "192.168.1.50");
        assertTrue(rm.isBlocked(IP_BIG, AppType.UNKNOWN, ""));
    }

    @Test
    public void ipRuleDoesNotMatchLittleEndianValue() {
        // Fixed: all classes pack IPs big-endian now, so the old little-endian value must not match.
        RuleManager rm = new RuleManager();
        rm.addRule("ip", "192.168.1.50");
        assertFalse(rm.isBlocked(IP_LITTLE, AppType.UNKNOWN, ""));
    }

    @Test(expected = IllegalArgumentException.class)
    public void unknownAppNameThrows() {
        // Fixed: the error now lists the valid apps, and main prints it and exits.
        new RuleManager().addRule("app", "Twitch");
    }

    // ---------- AppType ----------

    @Test
    public void fromSniMapsKnownSites() {
        assertEquals(AppType.YOUTUBE, AppType.fromSni("www.youtube.com"));
        assertEquals(AppType.YOUTUBE, AppType.fromSni("youtube.googleapis.com"));
        assertEquals(AppType.GOOGLE, AppType.fromSni("www.google.com"));
        assertEquals(AppType.TWITTER, AppType.fromSni("twitter.com"));
    }

    @Test
    public void fromSniFallbacks() {
        assertEquals(AppType.UNKNOWN, AppType.fromSni(null));
        assertEquals(AppType.UNKNOWN, AppType.fromSni(""));
        assertEquals(AppType.HTTPS, AppType.fromSni("example.org"));
    }

    @Test
    public void fromSniIgnoresLookAlikeNames() {
        // Fixed: names must match a domain suffix, so pineapple.com is not Apple.
        assertEquals(AppType.HTTPS, AppType.fromSni("pineapple.com"));
    }

    // ---------- FiveTuple ----------

    @Test
    public void fiveTupleWorksAsMapKeyAndReverseDiffers() {
        FiveTuple a = new FiveTuple(1, 2, 3, 4, (byte) 6);
        FiveTuple b = new FiveTuple(1, 2, 3, 4, (byte) 6);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, a.reverse());

        Map<FiveTuple, String> map = new HashMap<>();
        map.put(a, "flow");
        assertEquals("flow", map.get(b));
    }
}
