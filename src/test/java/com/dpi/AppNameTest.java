package com.dpi;

import static org.junit.Assert.*;

import com.dpi.engine.RuleManager;
import com.dpi.types.AppType;
import org.junit.Test;

public class AppNameTest {

    @Test
    public void fromNameIgnoresCaseAndSpaces() {
        assertEquals(AppType.YOUTUBE, AppType.fromName("youtube"));
        assertEquals(AppType.YOUTUBE, AppType.fromName("  YouTube "));
        assertEquals(AppType.TIKTOK, AppType.fromName("TIKTOK"));
    }

    @Test
    public void fromNameUnderstandsTwitterX() {
        assertEquals(AppType.TWITTER, AppType.fromName("Twitter"));
        assertEquals(AppType.TWITTER, AppType.fromName("Twitter/X"));
    }

    @Test
    public void fromNameErrorListsValidApps() {
        try {
            AppType.fromName("Twitch");
            fail("Should have thrown");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("Twitch"));
            assertTrue(e.getMessage().contains("youtube"));
        }
    }

    @Test(expected = IllegalArgumentException.class)
    public void unknownRuleTypeThrows() {
        new RuleManager().addRule("port", "443");
    }

    @Test
    public void fromDnsNameUsesAppOrFallsBackToDns() {
        assertEquals(AppType.YOUTUBE, AppType.fromDnsName("www.youtube.com"));
        assertEquals(AppType.TWITTER, AppType.fromDnsName("api.twitter.com"));
        assertEquals(AppType.DNS, AppType.fromDnsName("example.org"));
    }
}
