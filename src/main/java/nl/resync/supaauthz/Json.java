package nl.resync.supaauthz;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Complete JSON parser to a plain object tree, plus a canonical text form so
 * two values can be compared regardless of key order, whitespace or number
 * spelling (1, 1.0, 1e0). Used to compare PostgREST responses row by row.
 * Malformed input returns {@link #INVALID} instead of throwing; nesting is
 * limited to 200 levels so hostile bodies cannot overflow the stack.
 *
 * <p>Objects parse to LinkedHashMap, arrays to ArrayList, strings to String,
 * numbers to {@link Num}, booleans to Boolean and null to {@link #NULL}.
 */
final class Json {

    private static final int MAX_DEPTH = 200;
    private static final int MAX_EXPONENT_DIGITS = 6;

    private static final class Sentinel {
        private final String name;
        Sentinel(String name) { this.name = name; }
        @Override public String toString() { return name; }
    }

    /** Sentinel for JSON null. */
    static final Object NULL = new Sentinel("null");
    /** Sentinel returned for malformed input. */
    static final Object INVALID = new Sentinel("invalid");

    /** Longer number literals are compared as written instead of by value. */
    private static final int MAX_NUMBER_CHARS = 64;

    private Json() {}

    /** A JSON number, kept as written; equality is by numeric value where possible. */
    static final class Num {
        final String literal;
        private final String normal;

        Num(String literal) {
            this.literal = literal == null ? "" : literal;
            this.normal = normalise(this.literal);
        }

        private static String normalise(String lit) {
            int e = Math.max(lit.indexOf('e'), lit.indexOf('E'));
            if (e >= 0) {
                int i = e + 1;
                if (i < lit.length() && (lit.charAt(i) == '+' || lit.charAt(i) == '-')) i++;
                while (i < lit.length() - 1 && lit.charAt(i) == '0') i++;
                if (lit.length() - i > MAX_EXPONENT_DIGITS) return lit;
            }
            // BigDecimal is quadratic in the digits: a 100,000 digit numeric would take seconds.
            if (lit.length() > MAX_NUMBER_CHARS) return lit;
            try {
                BigDecimal d = new BigDecimal(lit);
                if (d.signum() == 0) return "0";
                return d.stripTrailingZeros().toString();
            } catch (NumberFormatException | ArithmeticException ex) {
                return lit;
            }
        }

        @Override public boolean equals(Object o) {
            return o instanceof Num && ((Num) o).normal.equals(normal);
        }

        @Override public int hashCode() { return normal.hashCode(); }

        @Override public String toString() { return literal; }
    }

    /** Parses JSON text; {@link #INVALID} if it is null, empty, malformed or too deep. */
    static Object parse(String text) {
        if (text == null) return INVALID;
        try {
            Parser p = new Parser(text);
            p.skipWs();
            Object v = p.value(0);
            p.skipWs();
            if (p.pos != text.length()) return INVALID;
            return v;
        } catch (Bad | StackOverflowError e) {
            return INVALID;
        }
    }

    /**
     * Deterministic JSON text of a value: keys sorted, no whitespace, numbers
     * normalised. Equal canonical text means equal content. "" for INVALID.
     */
    static String canonical(Object value) {
        if (value == INVALID) return "";
        StringBuilder sb = new StringBuilder();
        try {
            write(sb, value);
        } catch (StackOverflowError e) {
            return "";
        }
        return sb.toString();
    }

    /** Scalar as plain text; null for NULL, INVALID, objects and arrays. */
    static String text(Object value) {
        if (value instanceof String) return (String) value;
        if (value instanceof Num) return ((Num) value).literal;
        if (value instanceof Boolean) return value.toString();
        return null;
    }

    private static void write(StringBuilder sb, Object v) {
        if (v instanceof Map) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                sorted.put(String.valueOf(e.getKey()), e.getValue());
            }
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                quote(sb, e.getKey());
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object o : (List<?>) v) {
                if (!first) sb.append(',');
                first = false;
                write(sb, o);
            }
            sb.append(']');
        } else if (v instanceof String) {
            quote(sb, (String) v);
        } else if (v instanceof Num) {
            sb.append(((Num) v).normal);
        } else if (v instanceof Boolean) {
            sb.append(v.toString());
        } else if (v == null || v == NULL) {
            sb.append("null");
        } else {
            quote(sb, v.toString());
        }
    }

    private static void quote(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }

    /** Internal control-flow signal; never escapes {@link #parse}. */
    private static final class Bad extends RuntimeException {
        private static final long serialVersionUID = 1L;
        Bad() { super(null, null, false, false); }
    }

    private static final class Parser {
        private final String s;
        int pos;

        Parser(String s) { this.s = s; }

        void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
                else break;
            }
        }

        Object value(int depth) {
            if (pos >= s.length()) throw new Bad();
            char c = s.charAt(pos);
            switch (c) {
                case '{': return object(depth + 1);
                case '[': return array(depth + 1);
                case '"': return string();
                case 't': literal("true"); return Boolean.TRUE;
                case 'f': literal("false"); return Boolean.FALSE;
                case 'n': literal("null"); return NULL;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) return number();
                    throw new Bad();
            }
        }

        void literal(String word) {
            if (!s.startsWith(word, pos)) throw new Bad();
            pos += word.length();
        }

        Object object(int depth) {
            if (depth > MAX_DEPTH) throw new Bad();
            pos++; // {
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == '}') { pos++; return map; }
            while (true) {
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != '"') throw new Bad();
                String key = string();
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != ':') throw new Bad();
                pos++;
                skipWs();
                map.remove(key);
                map.put(key, value(depth));
                skipWs();
                if (pos >= s.length()) throw new Bad();
                char c = s.charAt(pos++);
                if (c == '}') return map;
                if (c != ',') throw new Bad();
            }
        }

        Object array(int depth) {
            if (depth > MAX_DEPTH) throw new Bad();
            pos++; // [
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ']') { pos++; return list; }
            while (true) {
                skipWs();
                list.add(value(depth));
                skipWs();
                if (pos >= s.length()) throw new Bad();
                char c = s.charAt(pos++);
                if (c == ']') return list;
                if (c != ',') throw new Bad();
            }
        }

        String string() {
            pos++; // opening quote
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (pos >= s.length()) throw new Bad();
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c < 0x20) throw new Bad();
                if (c != '\\') { sb.append(c); continue; }
                if (pos >= s.length()) throw new Bad();
                char e = s.charAt(pos++);
                switch (e) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'u':
                        if (pos + 4 > s.length()) throw new Bad();
                        int code = 0;
                        for (int i = 0; i < 4; i++) {
                            int d = Character.digit(s.charAt(pos + i), 16);
                            if (d < 0 || s.charAt(pos + i) > 'f') throw new Bad();
                            code = code * 16 + d;
                        }
                        pos += 4;
                        sb.append((char) code);
                        break;
                    default: throw new Bad();
                }
            }
        }

        Object number() {
            int start = pos;
            if (s.charAt(pos) == '-') pos++;
            if (pos >= s.length()) throw new Bad();
            if (s.charAt(pos) == '0') {
                pos++;
            } else if (isDigit(pos)) {
                while (isDigit(pos)) pos++;
            } else {
                throw new Bad();
            }
            if (pos < s.length() && s.charAt(pos) == '.') {
                pos++;
                if (!isDigit(pos)) throw new Bad();
                while (isDigit(pos)) pos++;
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
                if (!isDigit(pos)) throw new Bad();
                while (isDigit(pos)) pos++;
            }
            return new Num(s.substring(start, pos));
        }

        boolean isDigit(int i) {
            return i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9';
        }
    }
}
