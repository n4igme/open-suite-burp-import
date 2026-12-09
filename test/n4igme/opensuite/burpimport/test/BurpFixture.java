package n4igme.opensuite.burpimport.test;

import n4igme.opensuite.burpimport.BurpProjectReader;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Builds a minimal Burp project file for the reader's tests.
 *
 * <p>A real project is an append-only object heap, and the reader walks it by
 * address, so the fixture has to be a genuine heap rather than a canned blob:
 * header, self-describing objects, length-framed records and chunked
 * collections. Writing it here keeps the tests independent of any proprietary
 * project file, which cannot be committed.
 *
 * <p>Only what the reader reads is modelled — the Proxy history and the service
 * attached to each item. Repeater and the site map are not written.
 */
final class BurpFixture {

    /** One exchange to place in the history. */
    record Item(String host, int port, boolean secure, byte[] request, byte[] response) {}

    private static final int HEADER_SIZE = 72;
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final List<Integer> items = new ArrayList<>();
    private int projectRootAddress;
    private int schema = 226;

    static Item item(String host, int port, boolean secure, String request) {
        return new Item(host, port, secure, request.getBytes(StandardCharsets.ISO_8859_1), new byte[0]);
    }

    static Item item(String host, int port, boolean secure, String request, String response) {
        return new Item(host, port, secure,
                request.getBytes(StandardCharsets.ISO_8859_1),
                response.getBytes(StandardCharsets.ISO_8859_1));
    }

    BurpFixture schema(int schema) { this.schema = schema; return this; }

    /** Write the project; every item lands in the Proxy history. */
    byte[] build(String projectName, List<Item> exchanges) {
        writeHeaderPlaceholder();
        int nameString = string(projectName);
        for (Item i : exchanges) items.add(item(i));

        // Chunked collection: the chunk list points at an array of chunk
        // addresses, and each chunk is itself an array of item addresses.
        int chunkList;
        int chunkSize;
        if (items.isEmpty()) {
            chunkSize = 1;
            chunkList = chunkList(0, addressArray(List.of()));
        } else {
            chunkSize = items.size();
            int chunk = addressArray(items);
            chunkList = chunkList(1, addressArray(List.of(chunk)));
        }
        int collection = collection(items.size(), chunkSize, chunkList);

        int proxyRoot = proxyRoot(collection, collection);   // both views: the reader must dedupe
        projectRootAddress = projectRoot(proxyRoot, nameString);
        return finish();
    }

    // ---- objects ----------------------------------------------------------

    /** Header first, so object addresses are file offsets. */
    private void writeHeaderPlaceholder() {
        out.writeBytes(new byte[HEADER_SIZE]);
    }

    private int align() {
        while (out.size() % 8 != 0) out.write(0);
        return out.size();
    }

    /** A descriptor-backed object: field id to a value of its own width. */
    private int object(int type, int subtype, Object[]... fields) {
        align();
        int offset = out.size();
        int count = fields.length;
        int tableSize = 4 + count * 3;

        // Values start after the table, each field on its own 8-byte boundary so
        // every field is readable as 8 bytes like the reader assumes.
        int firstValue = tableSize + ((8 - (tableSize % 8)) % 8);
        int[] offsets = new int[count];
        for (int i = 0; i < count; i++) offsets[i] = firstValue + i * 8;
        int size = offsets[count - 1] + 8;

        byte[] buf = new byte[size];
        buf[0] = 0;                       // flags: a normal object
        buf[1] = (byte) type;
        buf[2] = (byte) subtype;
        buf[3] = (byte) count;
        for (int i = 0; i < count; i++) {
            int fieldId = (Integer) fields[i][0];
            buf[4 + i * 3] = (byte) fieldId;
            buf[5 + i * 3] = (byte) ((offsets[i] >> 8) & 0xff);
            buf[6 + i * 3] = (byte) (offsets[i] & 0xff);

            long value = (Long) fields[i][1];
            int width = (Integer) fields[i][2];
            for (int b = 0; b < width; b++) {
                buf[offsets[i] + b] = (byte) ((value >> (8 * (width - 1 - b))) & 0xff);
            }
        }
        out.writeBytes(buf);
        return offset;
    }

    private static Object[] field(int id, long value, int width) {
        return new Object[]{id, value, width};
    }

    /** int32 total, int32 logical, payload; the framing the reader validates. */
    private int byteRecord(byte[] payload) {
        align();
        int offset = out.size();
        int stored = Math.max(payload.length, 1);
        byte[] head = new byte[8];
        putInt(head, 0, 8 + stored);
        putInt(head, 4, payload.length);
        out.writeBytes(head);
        if (payload.length > 0) out.writeBytes(payload); else out.write(0);
        return offset;
    }

    /** UTF-16BE characters, counted as elements. */
    private int utf16(String s) {
        align();
        int offset = out.size();
        byte[] chars = s.getBytes(StandardCharsets.UTF_16BE);
        byte[] head = new byte[8];
        putInt(head, 0, 8 + Math.max(s.length() * 2, 1));
        putInt(head, 4, s.length());
        out.writeBytes(head);
        if (chars.length > 0) out.writeBytes(chars); else out.write(0);
        return offset;
    }

    /** An immutable string: field 0 is the character array. */
    private int string(String s) {
        return object(0, 0, new Object[][]{field(0, utf16(s), 8)});
    }

    private int service(String host, int port, boolean secure) {
        return object(0, 0,
                new Object[][]{field(0, string(host), 8),          // host
                        field(1, port, 4),                          // int32 port
                        field(2, secure ? 1 : 0, 1)});              // TLS flag
    }

    /**
     * A history item: field 2 the service wrapper, 15 the request, 18 the
     * response. A streamed exchange points 18 at an object instead of a record,
     * which is what a real Server-Sent Events item does.
     */
    private int item(Item i) {
        int wrapper = object(0, 0, new Object[][]{field(0, service(i.host(), i.port(), i.secure()), 8)});
        int request = byteRecord(i.request());
        if (i.response().length > 0) {
            int response = byteRecord(i.response());
            return object(1, 0, new Object[][]{
                    field(2, wrapper, 8), field(15, request, 8), field(18, response, 8)});
        }
        int streamObject = object(0, 1, new Object[][]{field(0, 1, 4)});
        return object(1, 0, new Object[][]{
                field(2, wrapper, 8), field(15, request, 8), field(18, streamObject, 8)});
    }

    /** Addresses as 8-byte elements under the same framing. */
    private int addressArray(List<Integer> addresses) {
        align();
        int offset = out.size();
        byte[] head = new byte[8];
        putInt(head, 0, 8 + Math.max(addresses.size() * 8, 1));
        putInt(head, 4, addresses.size());
        out.writeBytes(head);
        for (int a : addresses) {
            byte[] slot = new byte[8];
            putLong(slot, 0, a);
            out.writeBytes(slot);
        }
        return offset;
    }

    private int chunkList(int chunks, int arrayAddress) {
        return object(0, 0, new Object[][]{field(0, chunks, 4), field(1, arrayAddress, 8)});
    }

    private int collection(int size, int chunkSize, int chunkListAddress) {
        return object(0, 0, new Object[][]{
                field(0, size, 4), field(1, chunkSize, 4),
                field(2, chunkListAddress, 8), field(3, 0, 4)});
    }

    private int proxyRoot(int historyCollection, int savedCollection) {
        return object(0, 0, new Object[][]{
                field(0, historyCollection, 8), field(1, savedCollection, 8)});
    }

    private int projectRoot(int proxyRootAddress, int nameString) {
        return object(0, 0, new Object[][]{
                field(1, proxyRootAddress, 8),   // Proxy root
                field(6, nameString, 8)});       // project display name
    }

    // ---- header -----------------------------------------------------------

    private byte[] finish() {
        align();
        byte[] heap = out.toByteArray();
        byte[] file = new byte[heap.length + 8];    // trailing slack for 8-byte reads
        System.arraycopy(heap, 0, file, 0, heap.length);

        putInt(file, 0, BurpProjectReader.MAGIC);
        putInt(file, 4, BurpProjectReader.SUPPORTED_OUTER_VERSION);
        putInt(file, 8, BurpProjectReader.SUPPORTED_COMPATIBILITY);
        file[12] = (byte) (schema >> 8); file[13] = (byte) schema;
        file[14] = (byte) (schema >> 8); file[15] = (byte) schema;
        putInt(file, 16, 0x1234);                   // per-project random identifier
        putLong(file, 40, 0);                       // metadata root: unused here
        putLong(file, 48, Long.MAX_VALUE);          // physical-file address span
        putLong(file, 56, heap.length);             // allocation cursor
        putLong(file, 64, projectRootAddress);
        return file;
    }

    private static void putInt(byte[] b, int at, int v) {
        b[at] = (byte) (v >>> 24); b[at + 1] = (byte) (v >>> 16);
        b[at + 2] = (byte) (v >>> 8); b[at + 3] = (byte) v;
    }

    private static void putLong(byte[] b, int at, long v) {
        for (int i = 0; i < 8; i++) b[at + i] = (byte) (v >>> (56 - 8 * i));
    }
}
