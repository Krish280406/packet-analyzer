package com.dpi;

import static org.junit.Assert.*;

import com.dpi.engine.RuleManager;
import com.dpi.types.AppType;
import com.dpi.util.DomainUtils;
import org.junit.Test;

public class DomainMatchTest {

    @Test
    public void domainUtilsMatchesNameAndSubdomains() {
        assertTrue(DomainUtils.matches("facebook.com", "facebook.com"));
        assertTrue(DomainUtils.matches("www.facebook.com", "facebook.com"));
        assertTrue(DomainUtils.matches("a.b.facebook.com", "facebook.com"));
        assertTrue(DomainUtils.matches("WWW.Facebook.COM.", "facebook.com"));
    }

    @Test
    public void domainUtilsRejectsLookAlikes() {
        assertFalse(DomainUtils.matches("notfacebook.com", "facebook.com"));
        assertFalse(DomainUtils.matches("facebook.com.evil.org", "facebook.com"));
        assertFalse(DomainUtils.matches("", "facebook.com"));
        assertFalse(DomainUtils.matches(null, "facebook.com"));
        assertFalse(DomainUtils.matches("facebook.com", ""));
    }

    @Test
    public void domainUtilsAcceptsWildcardPrefix() {
        assertTrue(DomainUtils.matches("www.facebook.com", "*.facebook.com"));
        assertTrue(DomainUtils.matches("www.facebook.com", ".facebook.com"));
    }

    @Test
    public void fromSniMapsAllTestTrafficNames() {
        String[][] cases = {
            {"www.google.com", "GOOGLE"}, {"www.youtube.com", "YOUTUBE"},
            {"www.facebook.com", "FACEBOOK"}, {"www.instagram.com", "INSTAGRAM"},
            {"twitter.com", "TWITTER"}, {"api.twitter.com", "TWITTER"},
            {"www.amazon.com", "AMAZON"}, {"www.netflix.com", "NETFLIX"},
            {"github.com", "GITHUB"}, {"discord.com", "DISCORD"},
            {"zoom.us", "ZOOM"}, {"web.telegram.org", "TELEGRAM"},
            {"www.tiktok.com", "TIKTOK"}, {"open.spotify.com", "SPOTIFY"},
            {"www.cloudflare.com", "CLOUDFLARE"}, {"www.microsoft.com", "MICROSOFT"},
            {"www.apple.com", "APPLE"},
        };
        for (String[] c : cases) {
            assertEquals(c[0], AppType.valueOf(c[1]), AppType.fromSni(c[0]));
        }
    }

    @Test
    public void fromSniHandlesCaseTrailingDotAndYoutubeApi() {
        assertEquals(AppType.YOUTUBE, AppType.fromSni("WWW.YouTube.COM."));
        assertEquals(AppType.YOUTUBE, AppType.fromSni("youtube.googleapis.com"));
        assertEquals(AppType.YOUTUBE, AppType.fromSni("r1.googlevideo.com"));
        assertEquals(AppType.GOOGLE, AppType.fromSni("fonts.googleapis.com"));
        assertEquals(AppType.TWITTER, AppType.fromSni("t.co"));
    }

    @Test
    public void fromSniRejectsLookAlikes() {
        assertEquals(AppType.HTTPS, AppType.fromSni("pineapple.com"));
        assertEquals(AppType.HTTPS, AppType.fromSni("box.com"));            // not x.com
        assertEquals(AppType.HTTPS, AppType.fromSni("facebook.com.evil.org"));
        assertEquals(AppType.HTTPS, AppType.fromSni("notgoogle.com"));
    }

    @Test
    public void domainRuleBlocksSubdomainsNotLookAlikes() {
        RuleManager rm = new RuleManager();
        rm.addRule("domain", "facebook.com");
        assertTrue(rm.isBlocked(0, AppType.UNKNOWN, "m.facebook.com"));
        assertFalse(rm.isBlocked(0, AppType.UNKNOWN, "facebook.com.evil.org"));
        assertFalse(rm.isBlocked(0, AppType.UNKNOWN, ""));
    }
}
