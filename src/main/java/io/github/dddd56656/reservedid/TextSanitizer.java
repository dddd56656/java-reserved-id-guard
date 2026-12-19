package io.github.dddd56656.reservedid;

import com.ibm.icu.lang.UCharacter;
import com.ibm.icu.lang.UProperty;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Shared Unicode-safe string inspection, escaping, and bounded percent-decoding helpers.
 */
final class TextSanitizer {
    private static final int MAX_DECODE_PASSES = 3;

    private TextSanitizer() {
    }

    static String asciiLower(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                sb.append((char) (c + ('a' - 'A')));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    static boolean isPureAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7F) {
                return false;
            }
        }
        return true;
    }

    static boolean isWhiteSpaceCodePoint(int cp) {
        return Character.isWhitespace(cp) || Character.isSpaceChar(cp) || UCharacter.isUWhiteSpace(cp);
    }

    static boolean hasLeadingOrTrailingWhitespace(String s) {
        if (s.isEmpty()) {
            return false;
        }
        int first = s.codePointAt(0);
        int last = s.codePointBefore(s.length());
        return isWhiteSpaceCodePoint(first) || isWhiteSpaceCodePoint(last);
    }

    static String trimUnicodeWhitespace(String s) {
        int start = 0;
        int end = s.length();
        while (start < end) {
            int cp = s.codePointAt(start);
            if (!isWhiteSpaceCodePoint(cp)) {
                break;
            }
            start += Character.charCount(cp);
        }
        while (end > start) {
            int cp = s.codePointBefore(end);
            if (!isWhiteSpaceCodePoint(cp)) {
                break;
            }
            end -= Character.charCount(cp);
        }
        return s.substring(start, end);
    }

    static boolean isInvisibleOrBidi(int cp) {
        if (UCharacter.getType(cp) == UCharacter.FORMAT) {
            return true;
        }
        if (UCharacter.hasBinaryProperty(cp, UProperty.DEFAULT_IGNORABLE_CODE_POINT)) {
            return true;
        }
        return cp == 0x200B || cp == 0x200C || cp == 0x200D
                || cp == 0x200E || cp == 0x200F
                || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2060 && cp <= 0x2069)
                || cp == 0xFEFF;
    }

    static boolean isControl(int cp) {
        return UCharacter.getType(cp) == UCharacter.CONTROL;
    }

    static List<String> findControlCodePoints(String s) {
        Set<String> found = new LinkedHashSet<>();
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (isControl(cp)) {
                found.add(formatCodePoint(cp));
            }
            i += Character.charCount(cp);
        }
        return new ArrayList<>(found);
    }

    static List<String> findInvisibleCodePoints(String s) {
        Set<String> found = new LinkedHashSet<>();
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (isInvisibleOrBidi(cp)) {
                found.add(formatCodePoint(cp));
            }
            i += Character.charCount(cp);
        }
        return new ArrayList<>(found);
    }

    static String stripInvisibleAndControls(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (!isControl(cp) && !isInvisibleOrBidi(cp)) {
                sb.appendCodePoint(cp);
            }
            i += Character.charCount(cp);
        }
        return sb.toString();
    }

    static boolean containsCaseFoldTrap(String s) {
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (cp == 0x0130 || cp == 0x0131 || cp == 0x017F || cp == 0x212A) {
                return true;
            }
            i += Character.charCount(cp);
        }
        return false;
    }

    static String escapeForDisplay(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (cp >= 0x20 && cp <= 0x7E) {
                sb.append((char) cp);
            } else if (cp <= 0xFFFF) {
                sb.append(String.format("\\u%04X", cp));
            } else {
                sb.append(String.format("\\u{%X}", cp));
            }
            i += Character.charCount(cp);
        }
        return sb.toString();
    }

    static String formatCodePoint(int cp) {
        return String.format("U+%04X", cp);
    }

    static String percentDecodeBounded(String s) {
        String current = s;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            String next = decodeOnce(current);
            if (next.equals(current)) {
                break;
            }
            current = next;
            if (current.length() > IdentityPolicy.HARD_MAX_INPUT_LENGTH) {
                break;
            }
        }
        return current;
    }

    private static String decodeOnce(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        boolean changed = false;
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int hi = hexDigit(s.charAt(i + 1));
                int lo = hexDigit(s.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            byte[] bytes = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
            out.writeBytes(bytes);
            i++;
        }
        return changed ? out.toString(StandardCharsets.UTF_8) : s;
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return 10 + (c - 'a');
        }
        if (c >= 'A' && c <= 'F') {
            return 10 + (c - 'A');
        }
        return -1;
    }
}
