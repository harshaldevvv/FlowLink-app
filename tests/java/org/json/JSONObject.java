package org.json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Test stand-in for Android's org.json: only what the app code calls. */
public class JSONObject {
    private final Map<String, Object> map = new LinkedHashMap<>();

    public JSONObject() { }

    @SuppressWarnings("unchecked")
    public JSONObject(String json) throws JSONException {
        Object v = new Parser(json).value();
        if (!(v instanceof JSONObject)) throw new JSONException("not an object");
        map.putAll(((JSONObject) v).map);
    }

    public JSONObject put(String k, Object v) { map.put(k, v); return this; }
    public JSONObject put(String k, long v) { map.put(k, v); return this; }
    public JSONObject put(String k, int v) { map.put(k, (long) v); return this; }
    public JSONObject put(String k, boolean v) { map.put(k, v); return this; }

    private Object get(String k) throws JSONException {
        Object v = map.get(k);
        if (v == null) throw new JSONException("no " + k);
        return v;
    }

    public String getString(String k) throws JSONException { return get(k).toString(); }
    public long getLong(String k) throws JSONException { return ((Number) get(k)).longValue(); }
    public JSONObject getJSONObject(String k) throws JSONException { return (JSONObject) get(k); }
    public JSONArray getJSONArray(String k) throws JSONException { return (JSONArray) get(k); }
    public String optString(String k) { return optString(k, ""); }
    public String optString(String k, String d) { Object v = map.get(k); return v == null ? d : v.toString(); }
    public int optInt(String k, int d) { Object v = map.get(k); return v instanceof Number ? ((Number) v).intValue() : d; }
    public boolean optBoolean(String k) { return Boolean.TRUE.equals(map.get(k)); }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("{");
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (sb.length() > 1) sb.append(',');
            sb.append(quote(e.getKey())).append(':');
            Object v = e.getValue();
            sb.append(v instanceof String ? quote((String) v) : String.valueOf(v));
        }
        return sb.append('}').toString();
    }

    private static String quote(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') sb.append('\\').append(c);
            else if (c < 32) sb.append(String.format("\\u%04x", (int) c));
            else sb.append(c);
        }
        return sb.append('"').toString();
    }

    private static final class Parser {
        private final String s;
        private int i;

        Parser(String s) { this.s = s; }

        private char next() throws JSONException {
            while (i < s.length() && s.charAt(i) <= ' ') i++;
            if (i >= s.length()) throw new JSONException("unexpected end");
            return s.charAt(i++);
        }

        Object value() throws JSONException {
            char c = next();
            if (c == '"') return string();
            if (c == '{') {
                JSONObject o = new JSONObject();
                for (char d = next(); d != '}'; d = next()) {
                    if (d == ',') d = next();
                    String k = string();
                    next(); // :
                    o.map.put(k, value());
                }
                return o;
            }
            if (c == '[') {
                List<Object> list = new ArrayList<>();
                for (char d = next(); d != ']'; d = next()) {
                    if (d != ',') i--;
                    list.add(value());
                }
                return new JSONArray(list);
            }
            int start = i - 1;
            while (i < s.length() && ",}] \n".indexOf(s.charAt(i)) < 0) i++;
            String word = s.substring(start, i);
            if (word.equals("true") || word.equals("false")) return Boolean.valueOf(word);
            if (word.equals("null")) return null;
            try { return Long.valueOf(word); } catch (NumberFormatException e) { throw new JSONException("bad value"); }
        }

        private String string() {
            StringBuilder sb = new StringBuilder();
            for (char c = s.charAt(i++); c != '"'; c = s.charAt(i++)) {
                if (c == '\\') {
                    c = s.charAt(i++);
                    if (c == 'n') c = '\n';
                    else if (c == 't') c = '\t';
                    else if (c == 'r') c = '\r';
                    else if (c == 'u') { c = (char) Integer.parseInt(s.substring(i, i + 4), 16); i += 4; }
                }
                sb.append(c);
            }
            return sb.toString();
        }
    }
}
