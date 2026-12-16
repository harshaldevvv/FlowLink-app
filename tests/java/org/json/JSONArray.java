package org.json;

import java.util.List;

/** Test stand-in, read-only. */
public class JSONArray {
    private final List<Object> list;

    JSONArray(List<Object> list) { this.list = list; }

    public int length() { return list.size(); }
    public String getString(int i) { return list.get(i).toString(); }
}
