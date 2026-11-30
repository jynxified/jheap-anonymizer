package hack.jynxified.jheap_anonymizer.app;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

/**
 * Test helper that assembles a syntactically valid HPROF heap dump in memory, using an identifier size of 4 bytes.
 * Only the record types required by the tests are supported.
 */
final class HprofTestDumpBuilder {

    static final int IDENTIFIER_SIZE = 4;

    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    private final DataOutputStream out = new DataOutputStream(buffer);

    HprofTestDumpBuilder() {
        write(() -> {
            out.write("JAVA PROFILE 1.0.2".getBytes(StandardCharsets.US_ASCII));
            out.writeByte(0);
            out.writeInt(IDENTIFIER_SIZE);
            out.writeLong(0L); // Timestamp
        });
    }

    HprofTestDumpBuilder utf8(final long nameId, final String text) {
        final byte[] textBytes = text.getBytes(StandardCharsets.UTF_8);
        return topLevelRecord(TopLevelRecordType.HPROF_UTF8, concat(id(nameId), textBytes));
    }

    HprofTestDumpBuilder loadClass(final int classSerial, final long classObjectId, final long classNameId) {
        return topLevelRecord(TopLevelRecordType.HPROF_LOAD_CLASS,
                concat(u4(classSerial), id(classObjectId), u4(0), id(classNameId)));
    }

    HprofTestDumpBuilder frame(final long frameId, final long methodNameId, final long signatureId, final long sourceFileId) {
        return topLevelRecord(TopLevelRecordType.HPROF_FRAME,
                concat(id(frameId), id(methodNameId), id(signatureId), id(sourceFileId), u4(1), u4(42)));
    }

    HprofTestDumpBuilder heapDumpSegment(final byte[]... subRecords) {
        return topLevelRecord(TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT, concat(subRecords));
    }

    HprofTestDumpBuilder heapDumpEnd() {
        return topLevelRecord(TopLevelRecordType.HPROF_HEAP_DUMP_END, new byte[0]);
    }

    byte[] build() {
        return buffer.toByteArray();
    }

    HprofInputStream toInputStream() throws IOException {
        return new HprofInputStream(new ByteArrayInputStream(build()), 1024);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Sub-records (to be passed to heapDumpSegment)
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * A class dump with an empty constant pool, the given static fields (all of type int) and the given instance
     * fields (all of type int).
     */
    static byte[] classDump(final long classId, final long superClassId, final long[] staticFieldNameIds,
            final long[] instanceFieldNameIds) {
        return classDump(classId, superClassId, 0, staticFieldNameIds, instanceFieldNameIds);
    }

    /**
     * A class dump with the given number of constant pool entries (all of type int), the given static fields (all of
     * type int) and the given instance fields (all of type int).
     */
    static byte[] classDump(final long classId, final long superClassId, final int constantPoolSize,
            final long[] staticFieldNameIds, final long[] instanceFieldNameIds) {

        final ByteArrayOutputStream sub = new ByteArrayOutputStream();
        final byte intType = (byte) DataType.INTEGER.getTypeId();

        sub.writeBytes(concat(
                tag(SubLevelRecordType.HPROF_GC_CLASS_DUMP),
                id(classId), u4(0), id(superClassId),
                id(0), id(0), id(0), id(0), id(0), // Class loader, signers, protection domain, reserved #1/#2
                u4(4 * instanceFieldNameIds.length))); // Instance size

        sub.writeBytes(u2(constantPoolSize));
        for (int i = 0; i < constantPoolSize; i++) {
            sub.writeBytes(concat(u2(i), new byte[] { intType }, u4(i)));
        }

        sub.writeBytes(u2(staticFieldNameIds.length));
        for (final long nameId : staticFieldNameIds) {
            sub.writeBytes(concat(id(nameId), new byte[] { intType }, u4(1234)));
        }

        sub.writeBytes(u2(instanceFieldNameIds.length));
        for (final long nameId : instanceFieldNameIds) {
            sub.writeBytes(concat(id(nameId), new byte[] { intType }));
        }

        return sub.toByteArray();
    }

    /** An instance dump whose class has only int instance fields. */
    static byte[] instanceDump(final long objectId, final long classId, final int... intValues) {
        final byte[][] values = new byte[intValues.length][];
        for (int i = 0; i < intValues.length; i++) {
            values[i] = u4(intValues[i]);
        }
        return concat(tag(SubLevelRecordType.HPROF_GC_INSTANCE_DUMP),
                id(objectId), u4(0), id(classId), u4(4 * intValues.length), concat(values));
    }

    static byte[] objectArrayDump(final long arrayId, final long arrayClassId, final long... elementIds) {
        final byte[][] elements = new byte[elementIds.length][];
        for (int i = 0; i < elementIds.length; i++) {
            elements[i] = id(elementIds[i]);
        }
        return concat(tag(SubLevelRecordType.HPROF_GC_OBJ_ARRAY_DUMP),
                id(arrayId), u4(0), u4(elementIds.length), id(arrayClassId), concat(elements));
    }

    static byte[] intArrayDump(final long arrayId, final int... values) {
        final byte[][] elements = new byte[values.length][];
        for (int i = 0; i < values.length; i++) {
            elements[i] = u4(values[i]);
        }
        return concat(tag(SubLevelRecordType.HPROF_GC_PRIM_ARRAY_DUMP),
                id(arrayId), u4(0), u4(values.length), new byte[] { (byte) DataType.INTEGER.getTypeId() }, concat(elements));
    }

    static byte[] gcRootUnknown(final long objectId) {
        return concat(tag(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN), id(objectId));
    }

    static byte[] gcRootJniGlobal(final long objectId, final long jniGlobalRefId) {
        return concat(tag(SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL), id(objectId), id(jniGlobalRefId));
    }

    static byte[] gcRootThreadObject(final long threadObjectId) {
        return concat(tag(SubLevelRecordType.HPROF_GC_ROOT_THREAD_OBJ), id(threadObjectId), u4(1), u4(1));
    }

    static byte[] gcRootNativeStack(final long objectId) {
        return concat(tag(SubLevelRecordType.HPROF_GC_ROOT_NATIVE_STACK), id(objectId), u4(1));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Low-level helpers
    // ---------------------------------------------------------------------------------------------------------------

    private HprofTestDumpBuilder topLevelRecord(final TopLevelRecordType type, final byte[] body) {
        write(() -> {
            out.writeByte(type.getTag());
            out.writeInt(0); // Timestamp
            out.writeInt(body.length);
            out.write(body);
        });
        return this;
    }

    private static byte[] tag(final SubLevelRecordType type) {
        return new byte[] { type.getTag() };
    }

    static byte[] id(final long value) {
        return u4((int) value);
    }

    static byte[] u2(final int value) {
        return new byte[] { (byte) (value >>> 8), (byte) value };
    }

    static byte[] u4(final int value) {
        return new byte[] { (byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value };
    }

    static byte[] concat(final byte[]... parts) {
        final ByteArrayOutputStream result = new ByteArrayOutputStream();
        for (final byte[] part : parts) {
            result.writeBytes(part);
        }
        return result.toByteArray();
    }

    private interface IoAction {
        void run() throws IOException;
    }

    private void write(final IoAction action) {
        try {
            action.run();
        } catch (final IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
