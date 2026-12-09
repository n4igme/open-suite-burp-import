package n4igme.opensuite.burpimport;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Reads HTTP messages out of a Burp Suite project file ({@code .burp}).
 *
 * <p>A project is not a container of messages but an append-only object heap:
 * a 72-byte big-endian header points at a project root, objects are
 * self-describing (a descriptor table maps field IDs to offsets), and raw HTTP
 * messages sit in length-framed byte records. Field IDs are searched rather
 * than byte positions assumed, which is what lets one reader survive the schema
 * churn between Burp releases: the projects this was validated against span
 * schema 203 to 231.
 *
 * <p>Scope: header, object walker, chunked collections and Proxy history only.
 * Repeater pairs and the Target site map are the same walk with different roots
 * (project-root fields 2 and 3); scanner issues, Intruder state and
 * Collaborator DNS/SMTP are not mapped in the format at all.
 *
 * <p>Nothing here trusts the file: every read is bounds-checked, forwarding
 * records are depth-limited and cycle-checked, and a malformed structure raises
 * {@link BurpFormatException} rather than returning a partial message. The one
 * exception is an exchange whose response was never stored as bytes — a
 * streamed response, which Burp keeps as a structured object. That exchange is
 * imported with an empty response instead of failing the whole project, and is
 * counted in {@link Result#streamed()}.
 *
 * <p>Files larger than one buffer can address are mapped in windows, so a
 * multi-gigabyte engagement opens exactly like a small one.
 */
public final class BurpProjectReader implements Closeable {

    /** "f" 0x66, 0x85, 0x82, 0x80 — first four bytes of every project file. */
    public static final int MAGIC = 0x66858280;
    /** Outer storage version this reader understands. */
    public static final int SUPPORTED_OUTER_VERSION = 1;
    /** Compatibility word Burp writes alongside version 1 ("Ryt"). */
    public static final int SUPPORTED_COMPATIBILITY = 0x80527974;

    private static final int HEADER_SIZE = 72;
    /** Forwarded objects chain to their replacement; Burp rewrites history in place. */
    private static final int MAX_FORWARD_DEPTH = 16;
    /** Proxy root field: HTTP history collection. */
    private static final int PROXY_ROOT_FIELD = 1;
    /** Project root field: display name. */
    private static final int ROOT_NAME_FIELD = 6;
    /** Item field holding the request bytes. */
    private static final int REQUEST_FIELD = 15;
    /**
     * Where the exchange was sent. The item points at a small wrapper whose
     * field 0 is the service: a host string, an int32 port and a byte saying
     * whether TLS was used. Read rather than inferred, so an https exchange on a
     * non-443 port keeps its scheme.
     */
    private static final int ITEM_SERVICE_FIELD = 2;
    private static final int SERVICE_HOST_FIELD = 0;
    private static final int SERVICE_PORT_FIELD = 1;
    private static final int SERVICE_SECURE_FIELD = 2;
    /**
     * Item fields that can hold response bytes, in preference order. Normally
     * just 18. A streamed response (Server-Sent Events and similar) points 18
     * at a structured stream object and stores no readable bytes, so the
     * alternate slots are tried before the response is given up on.
     */
    private static final int[] RESPONSE_FIELDS = {18, 19, 20};

    /**
     * Mapping window size. One MappedByteBuffer cannot address more than
     * Integer.MAX_VALUE bytes, so larger projects are mapped in pieces; 512 MiB
     * keeps window arithmetic in int range and the map count low.
     */
    private static final long WINDOW = 512L * 1024 * 1024;

    /** Where an exchange was sent, exactly as Burp recorded it. */
    public record Service(String host, int port, boolean secure) {}

    /** One request/response pair as stored, in the bytes Burp captured. */
    public record Exchange(int number, Service service, byte[] request, byte[] response) {}

    /** What the header and project root say about a file. */
    public record Info(int schemaFloor, int schemaCurrent, int outerVersion,
                       String projectName, long allocationCursor, long fileSize) {}

    /**
     * What a walk delivered, without holding on to the messages themselves.
     *
     * @param entries      every item that carried a request
     * @param withResponse how many of those carried response bytes
     * @param streamed     how many carried no response bytes because the
     *                     response was a stream; their {@code response()} is empty
     */
    public record Stats(int entries, int withResponse, int streamed) {}

    private final FileChannel channel;
    private final long size;
    private final Map<Long, MappedByteBuffer> windows = new HashMap<>();
    private final Info info;
    private final long projectRoot;

    private BurpProjectReader(FileChannel channel, long size) {
        this.channel = channel;
        this.size = size;
        this.info = parseHeader();
        this.projectRoot = longAt(64);
    }

    /**
     * Open a project file. The file is memory-mapped in windows and read lazily,
     * so cost is proportional to the objects walked rather than file length: a
     * project preallocates space beyond its allocation cursor.
     */
    public static BurpProjectReader open(Path file) throws IOException {
        FileChannel ch = FileChannel.open(file, StandardOpenOption.READ);
        try {
            long size = ch.size();
            if (size < HEADER_SIZE) {
                throw new BurpFormatException("file is shorter than the 72-byte header: " + size);
            }
            return new BurpProjectReader(ch, size);
        } catch (RuntimeException | IOException e) {
            ch.close();
            throw e;
        }
    }

    public Info info() { return info; }

    /**
     * Walk the Proxy history and hand each exchange to {@code sink}, keeping
     * nothing. This is what an importer uses: a large engagement holds hundreds
     * of megabytes of messages, and materialising all of them at once costs far
     * more heap than streaming them one at a time.
     */
    public Stats stream(java.util.function.Consumer<Exchange> sink) {
        Obj root = resolve(projectRoot);
        long proxyRootAddress = address(root, PROXY_ROOT_FIELD);
        if (proxyRootAddress == 0) {
            throw new BurpFormatException("project root has no Proxy root (field " + PROXY_ROOT_FIELD + ")");
        }
        Obj proxyRoot = resolve(proxyRootAddress);

        Set<Long> seen = new HashSet<>();
        int entries = 0;
        int withResponse = 0;
        int streamed = 0;
        // Both collections may reference the same history item; Burp keeps a
        // live view and a saved view, so dedupe on the item address.
        for (int field : new int[] {0, 1}) {
            long collectionAddress = address(proxyRoot, field);
            if (collectionAddress == 0) continue;
            for (long itemAddress : chunkedSlots(collectionAddress)) {
                if (!seen.add(itemAddress)) continue;
                Obj item = resolve(itemAddress);
                long requestAddress = address(item, REQUEST_FIELD);
                if (requestAddress == 0) continue;   // recorded but never sent

                byte[] request = byteRecord(requestAddress);
                long responseAddress = firstByteRecord(item, RESPONSE_FIELDS);
                byte[] response;
                if (responseAddress == 0) {
                    // Streamed response: the request is intact and worth
                    // importing, the response was never stored as bytes.
                    response = new byte[0];
                    streamed++;
                } else {
                    response = byteRecord(responseAddress);
                    withResponse++;
                }
                entries++;
                sink.accept(new Exchange(entries, service(item), request, response));
            }
        }
        return new Stats(entries, withResponse, streamed);
    }

    /**
     * The exchange's service as Burp stored it, or null when the item carries no
     * readable one. Null is not fatal: the importer falls back to the Host
     * header, which always survives.
     */
    private Service service(Obj item) {
        try {
            long wrapperAddress = address(item, ITEM_SERVICE_FIELD);
            if (wrapperAddress == 0) return null;
            Obj wrapper = resolve(wrapperAddress);
            long serviceAddress = address(wrapper, 0);
            if (serviceAddress == 0) return null;

            Obj service = resolve(serviceAddress);
            String host = immutableString(address(service, SERVICE_HOST_FIELD));
            int port = intField(service, SERVICE_PORT_FIELD);
            if (host == null || host.isBlank() || port <= 0 || port > 65535) return null;
            return new Service(host, port, u8Field(service, SERVICE_SECURE_FIELD) != 0);
        } catch (BurpFormatException e) {
            // An item whose service is shaped differently than expected is not
            // worth failing the file over; the Host header covers it.
            return null;
        }
    }

    @Override public void close() throws IOException {
        windows.clear();
        channel.close();
    }

    // ---- header -----------------------------------------------------------

    private Info parseHeader() {
        if (i32(0) != MAGIC) {
            throw new BurpFormatException(String.format(
                    "not a Burp project: magic 0x%08x, expected 0x%08x", i32(0), MAGIC));
        }
        int outerVersion = i32(4);
        if (outerVersion < 0 || outerVersion > SUPPORTED_OUTER_VERSION) {
            throw new BurpFormatException("unsupported outer storage version: " + outerVersion);
        }
        int compatibility = i32(8);
        if (Integer.compareUnsigned(compatibility, SUPPORTED_COMPATIBILITY) > 0) {
            throw new BurpFormatException(String.format(
                    "unsupported compatibility value: 0x%08x", compatibility));
        }
        int schemaFloor = u16(12);
        int schemaCurrent = u16(14);

        long cursor = longAt(56);
        if (cursor < HEADER_SIZE || cursor > size) {
            throw new BurpFormatException("allocation cursor " + cursor
                    + " is outside the file (0.." + size + ")");
        }
        long metaRoot = longAt(40);
        if (metaRoot < 0) throw new BurpFormatException("negative metadata root address");

        String name;
        try {
            Obj root = resolve(longAt(64));
            name = immutableString(address(root, ROOT_NAME_FIELD));
        } catch (BurpFormatException e) {
            // A missing or unreadable name is not worth failing an import over;
            // the messages are what the user came for.
            name = null;
        }
        return new Info(schemaFloor, schemaCurrent, outerVersion, name, cursor, size);
    }

    // ---- object heap ------------------------------------------------------

    /** A compact object: type/subtype plus field ID to relative offset. */
    private record Obj(long offset, int type, int subtype, Map<Integer, Integer> fields) {}

    private Obj resolve(long address) {
        Set<Long> seen = new HashSet<>();
        long current = address;
        for (int depth = 0; depth <= MAX_FORWARD_DEPTH; depth++) {
            if (!seen.add(current)) {
                throw new BurpFormatException("forwarding cycle at address " + current);
            }
            int flags = u8(current);
            if ((flags & 1) != 0) {
                long replacement = longAt(current + 1);
                if (replacement <= 0) {
                    throw new BurpFormatException("invalid forwarding address " + replacement);
                }
                current = replacement;
                continue;
            }
            return readObject(current, flags);
        }
        throw new BurpFormatException("forwarding depth exceeds " + MAX_FORWARD_DEPTH
                + " at address " + address);
    }

    private Obj readObject(long offset, int flags) {
        checkBounds(offset, 4);
        int type = u8(offset + 1);
        int subtype = u8(offset + 2);
        int count = u8(offset + 3);
        int tableSize = 4 + count * 3;
        checkBounds(offset, tableSize);

        Map<Integer, Integer> fields = new HashMap<>(count * 2);
        int previous = tableSize - 1;
        for (int i = 0; i < count; i++) {
            long entry = offset + 4 + (long) i * 3;
            int fieldId = u8(entry);
            int relative = (short) u16(entry + 1);   // signed, big-endian
            if (fieldId >= 128) {
                throw new BurpFormatException("invalid field ID " + fieldId + " at " + entry);
            }
            if (fields.putIfAbsent(fieldId, relative) != null) {
                throw new BurpFormatException("duplicate field ID " + fieldId + " at " + entry);
            }
            // Fields are stored in ascending order after the table; anything
            // else means the object was not written by Burp and we are
            // mis-reading bytes, not tolerating a variant.
            if (relative < tableSize || relative <= previous) {
                throw new BurpFormatException("field " + fieldId + " offset " + relative
                        + " is out of order at " + entry);
            }
            checkBounds(offset, relative + 8);
            previous = relative;
        }
        return new Obj(offset, type, subtype, fields);
    }

    private long address(Obj obj, int fieldId) {
        Integer relative = obj.fields().get(fieldId);
        if (relative == null) return 0;
        long value = longAt(obj.offset() + relative);
        if (value < 0) {
            throw new BurpFormatException("negative object address in field " + fieldId);
        }
        return value;   // 0 means absent
    }

    private int intField(Obj obj, int fieldId) {
        Integer relative = obj.fields().get(fieldId);
        if (relative == null) return 0;
        return i32(obj.offset() + relative);
    }

    private int u8Field(Obj obj, int fieldId) {
        Integer relative = obj.fields().get(fieldId);
        if (relative == null) return 0;
        return u8(obj.offset() + relative);
    }

    /** First of the given fields whose address is a well-formed byte record. */
    private long firstByteRecord(Obj obj, int[] fieldIds) {
        for (int fieldId : fieldIds) {
            long candidate = address(obj, fieldId);
            if (candidate != 0 && looksLikeByteRecord(candidate)) return candidate;
        }
        return 0;
    }

    /**
     * A record's framing is self-checking — total must equal 8 + logical — which
     * is what separates a response slot holding raw bytes from one holding a
     * stream object.
     */
    private boolean looksLikeByteRecord(long offset) {
        if (offset < 0 || offset + 8 > size) return false;
        int total = i32(offset);
        int logical = i32(offset + 4);
        return logical >= 0 && total == 8 + Math.max(logical, 1);
    }

    // ---- records ----------------------------------------------------------

    /** Length-framed bytes: int32 total, int32 logical, payload[logical]. */
    private byte[] byteRecord(long offset) {
        checkBounds(offset, 8);
        int total = i32(offset);
        int logical = i32(offset + 4);
        if (logical < 0) throw new BurpFormatException("negative record length at " + offset);
        int stored = Math.max(logical, 1);   // an empty record still reserves one byte
        if (total != 8 + stored) {
            throw new BurpFormatException("record at " + offset + " declares " + total
                    + " bytes, expected " + (8 + stored));
        }
        checkBounds(offset, total);
        byte[] payload = new byte[logical];
        copy(offset + 8, payload);
        return payload;
    }

    /** Fixed-width address arrays share the framing; logical length counts elements. */
    private long[] addressArray(long offset) {
        checkBounds(offset, 8);
        int total = i32(offset);
        int count = i32(offset + 4);
        if (count < 0) throw new BurpFormatException("negative array count at " + offset);
        long payloadSize = (long) count * 8;
        if (total != 8 + Math.max(payloadSize, 1)) {
            throw new BurpFormatException("address array at " + offset + " declares " + total
                    + " bytes, expected " + (8 + Math.max(payloadSize, 1)));
        }
        checkBounds(offset, total);
        long[] out = new long[count];
        for (int i = 0; i < count; i++) {
            long value = longAt(offset + 8 + (long) i * 8);
            if (value < 0) throw new BurpFormatException("negative address in array at " + offset);
            out[i] = value;
        }
        return out;
    }

    // ---- collections ------------------------------------------------------

    /**
     * Chunked collections store their slots in fixed-size chunks (200 in every
     * sample so far): field 0 logical size, 1 chunk size, 2 chunk-list object,
     * 3 leading physical-slot offset.
     */
    private long[] chunkedSlots(long collectionAddress) {
        Obj collection = resolve(collectionAddress);
        int size = intField(collection, 0);
        int chunkSize = intField(collection, 1);
        long chunkListAddress = address(collection, 2);
        int leadingOffset = intField(collection, 3);

        if (size < 0) throw new BurpFormatException("negative collection size: " + size);
        if (chunkSize <= 0) throw new BurpFormatException("invalid chunk size: " + chunkSize);
        if (leadingOffset < 0) throw new BurpFormatException("negative leading offset: " + leadingOffset);
        if (chunkListAddress == 0) throw new BurpFormatException("collection has no chunk list");

        Obj chunkList = resolve(chunkListAddress);
        int chunkCount = intField(chunkList, 0);
        long chunkArrayAddress = address(chunkList, 1);
        if (chunkCount < 0) throw new BurpFormatException("negative chunk count: " + chunkCount);
        if (chunkArrayAddress == 0) throw new BurpFormatException("chunk list has no array");

        long[] chunkAddresses = addressArray(chunkArrayAddress);
        if (chunkCount > chunkAddresses.length) {
            throw new BurpFormatException("chunk count " + chunkCount
                    + " exceeds array capacity " + chunkAddresses.length);
        }

        long[] slots = new long[size];
        Map<Long, long[]> chunkCache = new HashMap<>();
        for (int logical = 0; logical < size; logical++) {
            int physical = leadingOffset + logical;
            int chunkIndex = physical / chunkSize;
            int slotIndex = physical % chunkSize;
            if (chunkIndex >= chunkCount) {
                throw new BurpFormatException("logical slot " + logical
                        + " needs chunk " + chunkIndex + ", only " + chunkCount + " present");
            }
            long chunkAddress = chunkAddresses[chunkIndex];
            if (chunkAddress == 0) {
                throw new BurpFormatException("chunk " + chunkIndex + " has a null address");
            }
            long[] chunk = chunkCache.computeIfAbsent(chunkAddress, this::addressArray);
            if (chunk.length != chunkSize) {
                throw new BurpFormatException("chunk " + chunkIndex + " holds " + chunk.length
                        + " slots, expected " + chunkSize);
            }
            if (chunk[slotIndex] == 0) {
                throw new BurpFormatException("logical slot " + logical + " is null");
            }
            slots[logical] = chunk[slotIndex];
        }
        return slots;
    }

    // ---- strings ----------------------------------------------------------

    /** An immutable string is a UTF-16BE character array behind field 0. */
    private String immutableString(long address) {
        if (address == 0) return null;
        Obj string = resolve(address);
        long charsAddress = address(string, 0);
        if (charsAddress == 0) return null;

        checkBounds(charsAddress, 8);
        int total = i32(charsAddress);
        int count = i32(charsAddress + 4);
        if (count < 0 || total != 8 + Math.max((long) count * 2, 1)) {
            return null;
        }
        checkBounds(charsAddress, total);
        byte[] chars = new byte[count * 2];
        copy(charsAddress + 8, chars);
        try {
            return StandardCharsets.UTF_16BE.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(chars))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    // ---- windowed mapping -------------------------------------------------

    /**
     * The buffer holding {@code offset}, mapped on first use. One mapping per
     * window because a single buffer cannot address more than 2 GiB.
     */
    private MappedByteBuffer window(long offset) {
        long index = offset / WINDOW;
        MappedByteBuffer buffer = windows.get(index);
        if (buffer != null) return buffer;

        long start = index * WINDOW;
        long length = Math.min(WINDOW, size - start);
        try {
            buffer = channel.map(FileChannel.MapMode.READ_ONLY, start, length);
        } catch (IOException e) {
            throw new BurpFormatException("cannot map bytes at " + start + ": " + e.getMessage());
        }
        buffer.order(ByteOrder.BIG_ENDIAN);
        windows.put(index, buffer);
        return buffer;
    }

    /** Copy bytes out of the heap, however many windows they span. */
    private void copy(long offset, byte[] dest) {
        int written = 0;
        while (written < dest.length) {
            long at = offset + written;
            MappedByteBuffer buffer = window(at);
            int position = (int) (at % WINDOW);
            int chunk = Math.min(dest.length - written, buffer.limit() - position);
            ByteBuffer view = buffer.duplicate();
            view.position(position);
            view.get(dest, written, chunk);
            written += chunk;
        }
    }

    // ---- primitive reads --------------------------------------------------

    private void checkBounds(long offset, long length) {
        if (offset < 0 || length < 0 || offset + length > size) {
            throw new BurpFormatException("read of " + length + " bytes at " + offset
                    + " exceeds the file (" + size + ")");
        }
    }

    private int u8(long offset) {
        checkBounds(offset, 1);
        return window(offset).get((int) (offset % WINDOW)) & 0xff;
    }

    private int u16(long offset) {
        checkBounds(offset, 2);
        return window(offset).getShort((int) (offset % WINDOW)) & 0xffff;
    }

    private int i32(long offset) {
        checkBounds(offset, 4);
        return window(offset).getInt((int) (offset % WINDOW));
    }

    private long longAt(long offset) {
        checkBounds(offset, 8);
        return window(offset).getLong((int) (offset % WINDOW));
    }

    /** Raised when a file is not a Burp project or is structurally unsound. */
    public static class BurpFormatException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        public BurpFormatException(String message) { super(message); }
    }
}
