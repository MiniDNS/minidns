/*
 * Copyright 2015-2024 the original author or authors
 *
 * This software is licensed under the Apache License, Version 2.0,
 * the GNU Lesser General Public License version 2 or later ("LGPL")
 * and the WTFPL.
 * You may choose either license to govern your use of this software only
 * upon the condition that you accept all of the terms of either
 * the Apache License 2.0, the LGPL 2.1+ or the WTFPL.
 */
package org.minidns.dnsname;

import static org.minidns.Assert.assertCsEquals;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import org.minidns.dnslabel.DnsLabel;

public class DnsNameTest {

    @Test
    public void sizeTest() {
        assertEquals(1, DnsName.from("").size());
        assertEquals(13, DnsName.from("example.com").size());
        assertEquals(16, DnsName.from("dömäin").size());
        assertEquals(24, DnsName.from("dömäin.example").size());
    }

    @Test
    public void toByteArrayTest() {
        assertArrayEquals(new byte[] {0}, DnsName.from("").getBytes());
        assertArrayEquals(new byte[] {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}, DnsName.from("example").getBytes());
        assertArrayEquals(new byte[] {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}, DnsName.from("example.com").getBytes());
        assertArrayEquals(new byte[] {14, 'x', 'n', '-', '-', 'd', 'm', 'i', 'n', '-', 'm', 'o', 'a', '0', 'i', 0}, DnsName.from("dömäin").getBytes());
    }

    @Test
    public void parseTest() throws IOException {
        byte[] test = new byte[] {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0};
        assertCsEquals("example", DnsName.parse(new DataInputStream(new ByteArrayInputStream(test)), test));
        test = new byte[] {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
        assertCsEquals("example.com", DnsName.parse(new DataInputStream(new ByteArrayInputStream(test)), test));
    }

    @Test
    public void parseLabelWillNullByteTest() throws IOException {
        byte[] test = new byte[] {6, 'v', 'i', 'c', 't', 'i', 'm', 4, 'o', 'r', 'g', 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0};

        DnsName dnsName = parse(test);
        assertCsEquals("victim.org␀.example.org", dnsName);

        DnsLabel orgWithoutNullByte = dnsName.getLabel(0);
        assertArrayEquals(new char[] { 'o', 'r', 'g'}, orgWithoutNullByte.getRawLabel().toCharArray());

        DnsLabel orgWithNullByte = dnsName.getLabel(2);
        assertArrayEquals(new char[] { 'o', 'r', 'g', '\0'}, orgWithNullByte.getRawLabel().toCharArray());
        assertArrayEquals(new char[] { 'o', 'r', 'g', '␀'}, orgWithNullByte.toString().toCharArray());
    }

    private static DnsName parse(byte[] bytes) throws IOException {
        return DnsName.parse(new DataInputStream(new ByteArrayInputStream(bytes)), bytes);
    }

    private static DnsName parse(byte[] bytes, int offset) throws IOException {
        return DnsName.parse(new DataInputStream(new ByteArrayInputStream(bytes, offset, bytes.length - offset)), bytes);
    }

    @Test
    public void parseMaxLengthTest() throws IOException {
        // 3 * (1 + 63) + (1 + 61) + 1 = 255 octets.
        byte[] test = new byte[DnsName.MAX_DNSNAME_LENGTH_IN_OCTETS];
        Arrays.fill(test, (byte) 'a');
        test[0] = test[64] = test[128] = 63;
        test[192] = 61;
        test[254] = 0;

        DnsName dnsName = parse(test);
        assertEquals(4, dnsName.getLabelCount());
        assertArrayEquals(test, dnsName.getBytes());
    }

    @Test
    public void parseMaxLabelsTest() throws IOException {
        // 127 * (1 + 1) + 1 = 255 octets.
        byte[] test = new byte[DnsName.MAX_DNSNAME_LENGTH_IN_OCTETS];
        for (int i = 0; i < 127; i++) {
            test[2 * i] = 1;
            test[2 * i + 1] = 'a';
        }

        DnsName dnsName = parse(test);
        assertEquals(127, dnsName.getLabelCount());
        assertArrayEquals(test, dnsName.getBytes());
    }

    @Test
    public void parseCompressedTest() throws IOException {
        byte[] test = new byte[] {
            3, 'c', 'o', 'm', 0,
            7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', (byte) 0xc0, 0,
            3, 'w', 'w', 'w', (byte) 0xc0, 5,
            (byte) 0xc0, 15,
        };

        assertCsEquals("example.com", parse(test, 5));
        assertCsEquals("www.example.com", parse(test, 15));
        assertCsEquals("www.example.com", parse(test, 21));
    }

    @Test
    public void parsePointerOutsideOfDataTest() {
        byte[] test = new byte[] {(byte) 0xff, (byte) 0xff};
        assertThrows(IOException.class, () -> parse(test));
    }

    @Test
    public void parsePointerToTruncatedPointerTest() {
        byte[] test = new byte[] {(byte) 0xc0, 2, (byte) 0xc0};
        assertThrows(IOException.class, () -> parse(test));
    }

    @Test
    public void parsePointerToLabelExceedingDataTest() {
        byte[] test = new byte[] {(byte) 0xc0, 2, 63, 'a'};
        assertThrows(IOException.class, () -> parse(test));
    }

    @Test
    public void parsePointerToUnterminatedNameTest() {
        byte[] test = new byte[] {(byte) 0xc0, 2, 1, 'a'};
        assertThrows(IOException.class, () -> parse(test));
    }

    @Test
    public void parsePointerCycleTest() {
        byte[] selfPointer = new byte[] {(byte) 0xc0, 0};
        assertThrows(IOException.class, () -> parse(selfPointer));

        byte[] cycle = new byte[] {(byte) 0xc0, 2, (byte) 0xc0, 0};
        assertThrows(IOException.class, () -> parse(cycle));
    }

    @Test
    public void parseEmptyLabelsTest() {
        byte[] emptyLabelWithinLabel = new byte[] {4, 'a', '.', '.', 'b', 0};
        assertThrows(IOException.class, () -> parse(emptyLabelWithinLabel));

        byte[] labelSeparatorOnly = new byte[] {1, '.', 0};
        assertThrows(IOException.class, () -> parse(labelSeparatorOnly));
    }

    @Test
    public void parseUnsupportedLabelTypeTest() {
        byte[] test = new byte[66];
        Arrays.fill(test, (byte) 'a');
        test[0] = 0x40;
        test[65] = 0;
        assertThrows(IOException.class, () -> parse(test));
    }

    @Test
    public void parseTooLongTest() {
        // 128 * (1 + 1) + 1 = 257 octets.
        byte[] test = new byte[257];
        for (int i = 0; i < 128; i++) {
            test[2 * i] = 1;
            test[2 * i + 1] = 'a';
        }
        assertThrows(IOException.class, () -> parse(test));
    }

    @Test
    public void parseTooLongCompressedTest() {
        // The 6 octets at offset 251 followed by the 251 octets at offset 0 form a DNS name of 257 octets.
        byte[] test = new byte[251 + 6 + 2];
        for (int i = 0; i < 125; i++) {
            test[2 * i] = 1;
            test[2 * i + 1] = 'a';
        }
        test[251] = 5;
        Arrays.fill(test, 252, 257, (byte) 'b');
        test[257] = (byte) 0xc0;
        test[258] = 0;
        assertThrows(IOException.class, () -> parse(test, 251));
    }

    @Test
    public void constructInvalid() throws IOException {
        DnsName.from("foo\\0nullbar");
    }

    @Test
    public void equalsTest() {
        assertEquals(DnsName.from(""), DnsName.from("."));
    }

    @Test
    public void testStripToParts() {
        assertCsEquals(DnsName.from("www.example.com"), DnsName.from("www.example.com").stripToLabels(3));
        assertCsEquals(DnsName.from("example.com"), DnsName.from("www.example.com").stripToLabels(2));
        assertCsEquals(DnsName.from("com"), DnsName.from("www.example.com").stripToLabels(1));
        assertCsEquals(DnsName.from("."), DnsName.from("www.example.com").stripToLabels(0));
    }

    @Test
    public void testStripToPartsIllegal() {
        assertThrows(IllegalArgumentException.class, () ->
            DnsName.from("").stripToLabels(1)
        );
    }

    @Test
    public void testStripToPartsIllegalLong() {
        assertThrows(IllegalArgumentException.class, () ->
            DnsName.from("example.com").stripToLabels(3)
       );
    }

    @Test
    public void testConcact() {
        String leftString = "foo.bar.de";
        String rightString = "example.org";
        DnsName left = DnsName.from(leftString);
        DnsName right = DnsName.from(rightString);

        DnsName concated = DnsName.from(left, right);
        DnsName expected = DnsName.from(leftString + '.' + rightString);
        assertEquals(expected, concated);
    }

    @Test
    public void testFromVarargs() {
        String leftString = "leftmost.left";
        String middleString = "leftMiddle.middle.rightMiddle";
        String rightString = "right.rightMost";
        DnsName left = DnsName.from(leftString);
        DnsName middle = DnsName.from(middleString);
        DnsName right = DnsName.from(rightString);

        DnsName name = DnsName.from(left, middle, right);

        String completeString = leftString + '.' + middleString + '.' + rightString;
        assertEquals(name.getRawAce(), completeString);

        DnsName expected = DnsName.from(completeString);
        assertEquals(name, expected);
    }

    @Test
    public void caseInsenstiveCompare() {
        DnsName lowercase = DnsName.from("cs.fau.de");
        DnsName uppercase = DnsName.from("CS.fau.de");

        assertEquals(lowercase, uppercase);
    }

    @Test
    public void rawFieldsKeepCase() {
        String mixedCaseDnsName = "UP.low.UP.low.UP";
        DnsName mixedCase = DnsName.from(mixedCaseDnsName);

        assertEquals(mixedCaseDnsName, mixedCase.getRawAce());
    }

    @Test
    public void getLabelsTest() {
        final String tldLabelString = "tld";
        final String secondLevelString = "second-level-domain";
        final String thirdLevelString = "third-level-domain";
        final String dnsNameString = thirdLevelString + '.' + secondLevelString + '.' + tldLabelString;
        final DnsName dnsName = DnsName.from(dnsNameString);

        DnsLabel[] labels = dnsName.getLabels();
        assertEquals(tldLabelString, labels[0].label);
        assertEquals(secondLevelString, labels[1].label);
        assertEquals(thirdLevelString, labels[2].label);
    }

    @Test
    public void trailingDotDnsNameFromTest() {
        final String trailingDotDnsName = "foo.bar.";
        DnsName dnsName = DnsName.from(trailingDotDnsName);
        assertEquals("foo.bar", dnsName.ace);
    }

    @Test
    public void fromWithChild() {
        DnsName parent = DnsName.from("example.org");
        String child = "foo";
        DnsName dnsName = DnsName.from(child, parent);
        assertEquals("foo.example.org", dnsName.ace);
    }

    @Test
    public void fromWithChildAndGrandchild() {
        DnsName parent = DnsName.from("example.org");
        DnsLabel grandChild = DnsLabel.from("foo");
        DnsLabel child = DnsLabel.from("bar");
        DnsName dnsName = DnsName.from(grandChild, child, parent);
        assertEquals("foo.bar.example.org", dnsName.ace);
    }

    @Test
    public void getHostpartLabel() {
        DnsName dnsName = DnsName.from("foo.example.org");
        DnsLabel hostpart = dnsName.getHostpartLabel();
        assertEquals("foo", hostpart.toString());
    }

    @Test
    public void replaceSuffix() {
        DnsName dnsName = DnsName.from("Foo.bar.Example.org");
        DnsName result = dnsName.replaceSuffix(DnsName.from("example.org"), DnsName.from("example.net"));
        assertEquals(DnsName.from("foo.bar.example.net"), result);
        // The raw labels of the replaced part are preserved.
        assertEquals("Foo.bar.example.net", result.getRawAce());
    }

    @Test
    public void replaceSuffixWithRoot() {
        DnsName dnsName = DnsName.from("foo.example.org");
        DnsName result = dnsName.replaceSuffix(DnsName.from("example.org"), DnsName.ROOT);
        assertEquals(DnsName.from("foo"), result);
    }

    @Test
    public void replaceSuffixOfRoot() {
        DnsName dnsName = DnsName.from("foo.example.org");
        DnsName result = dnsName.replaceSuffix(DnsName.ROOT, DnsName.from("example.net"));
        assertEquals(DnsName.from("foo.example.org.example.net"), result);
    }

    @Test
    public void replaceSuffixWholeName() {
        DnsName dnsName = DnsName.from("example.org");
        DnsName result = dnsName.replaceSuffix(DnsName.from("example.org"), DnsName.from("example.net"));
        assertEquals(DnsName.from("example.net"), result);
    }

    @Test
    public void replaceSuffixNotAChild() {
        DnsName dnsName = DnsName.from("foo.example.org");
        assertThrows(IllegalArgumentException.class,
                () -> dnsName.replaceSuffix(DnsName.from("example.net"), DnsName.from("example.com")));
    }

    @Test
    public void replaceSuffixResultTooLong() {
        String label = "a123456789012345678901234567890123456789012345678901234567890";
        // 4 * 62 + 4 + 1 = 253 octets.
        DnsName dnsName = DnsName.from(label + '.' + label + '.' + label + '.' + label + ".org");
        assertThrows(InvalidDnsNameException.DNSNameTooLongException.class,
                () -> dnsName.replaceSuffix(DnsName.from("org"), DnsName.from("example.org")));
    }
}
