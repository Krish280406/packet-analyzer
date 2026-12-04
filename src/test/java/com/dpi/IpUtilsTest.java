package com.dpi;

import static org.junit.Assert.*;

import com.dpi.util.IpUtils;
import org.junit.Test;

public class IpUtilsTest {

    @Test
    public void convertsToBigEndianNumber() {
        assertEquals(3232235826L, IpUtils.toLong("192.168.1.50"));
        assertEquals(0L, IpUtils.toLong("0.0.0.0"));
        assertEquals(4294967295L, IpUtils.toLong("255.255.255.255"));
    }

    @Test
    public void convertsBackToDottedForm() {
        assertEquals("192.168.1.50", IpUtils.toDotted(IpUtils.toLong("192.168.1.50")));
        assertEquals("8.8.8.8", IpUtils.toDotted(IpUtils.toLong("8.8.8.8")));
    }

    @Test
    public void rejectsBadAddresses() {
        String[] bad = {"1.2.3", "300.1.1.1", "a.b.c.d", "1.2.3.4.5", ""};
        for (String ip : bad) {
            try {
                IpUtils.toLong(ip);
                fail("Should have rejected: " + ip);
            } catch (IllegalArgumentException expected) {
                // good
            }
        }
    }
}
