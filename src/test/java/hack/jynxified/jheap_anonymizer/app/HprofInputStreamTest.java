package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class HprofInputStreamTest {

    private static byte[] concat(final byte[]... parts) {
        int total = 0;
        for (final byte[] part : parts) {
            total += part.length;
        }
        final byte[] result = new byte[total];
        int pos = 0;
        for (final byte[] part : parts) {
            System.arraycopy(part, 0, result, pos, part.length);
            pos += part.length;
        }
        return result;
    }

    private static byte[] bytes(final int... values) {
        final byte[] result = new byte[values.length];
        for (int i = 0; i < values.length; i++) {
            result[i] = (byte) values[i];
        }
        return result;
    }

    private static byte[] intBytes(final int value) {
        return bytes((value >>> 24) & 0xFF, (value >>> 16) & 0xFF, (value >>> 8) & 0xFF, value & 0xFF);
    }

    private static byte[] nullTerminatedString(final String text) {
        final byte[] textBytes = text.getBytes(StandardCharsets.UTF_8);
        final byte[] result = new byte[textBytes.length + 1];
        System.arraycopy(textBytes, 0, result, 0, textBytes.length);
        result[textBytes.length] = 0;
        return result;
    }

    private static byte[] validHeader(final String fileId, final int identifierSize) {
        return concat(nullTerminatedString(fileId), intBytes(identifierSize), new byte[8]);
    }

    private static byte[] topLevelRecord(final byte tag, final int bodySize) {
        return concat(bytes(tag), new byte[4], intBytes(bodySize));
    }

    private static byte[] subLevelRecord(final byte tag) {
        return bytes(tag);
    }

    private static HprofInputStream createStream(final byte[] data) throws IOException {
        return new HprofInputStream(new ByteArrayInputStream(data), 1024);
    }

    private static HprofInputStream createStreamWithPayload(final byte[] payload) throws IOException {
        return createStream(concat(validHeader("JAVA PROFILE 1.0.2", 4), payload));
    }

    @Nested
    class ConstructorGoodCaseTests {

        @Test
        void shouldParseValidHeaderAndExposeFileIdAndIdentifierSize() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 8);

            final HprofInputStream stream = createStream(header);

            assertThat(stream.getFileId()).isEqualTo("JAVA PROFILE 1.0.2");
            assertThat(stream.getIdentifierSize()).isEqualTo(8);
            assertThat(stream.getBytesReadInTotal()).isEqualTo(header.length);
        }

        @Test
        void shouldAcceptFileIdWithAdditionalSuffixAfterRequiredPrefix() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.1", 4);

            final HprofInputStream stream = createStream(header);

            assertThat(stream.getFileId()).isEqualTo("JAVA PROFILE 1.0.1");
        }

        @Test
        void shouldAcceptMinimumValidIdentifierSizeOfOne() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 1);

            final HprofInputStream stream = createStream(header);

            assertThat(stream.getIdentifierSize()).isEqualTo(1);
        }
    }

    @Nested
    class ConstructorBadCaseTests {

        @Test
        void shouldThrowIOExceptionWhenFileIdDoesNotStartWithRequiredPrefix() {
            final byte[] header = validHeader("NOT A VALID HEADER", 4);

            assertThatThrownBy(() -> createStream(header))
                    .isInstanceOf(IOException.class)
                    .hasMessage("File is not a valid Java HPROF heap dump file");
        }

        @Test
        void shouldThrowIOExceptionWhenIdentifierSizeIsZero() {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 0);

            assertThatThrownBy(() -> createStream(header))
                    .isInstanceOf(IOException.class)
                    .hasMessage("File contains invalid identifier size of 0 byte(s)");
        }

        @Test
        void shouldThrowIOExceptionWhenIdentifierSizeIsNegative() {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", -1);

            assertThatThrownBy(() -> createStream(header))
                    .isInstanceOf(IOException.class)
                    .hasMessage("File contains invalid identifier size of -1 byte(s)");
        }

        @Test
        void shouldThrowEOFExceptionWhenStreamEndsBeforeFileIdNullTerminatorIsFound() {
            final byte[] truncatedFileId = "JAVA PROFILE".getBytes(StandardCharsets.UTF_8);

            assertThatThrownBy(() -> createStream(truncatedFileId))
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Unexpected end of file while reading string");
        }

        @Test
        void shouldThrowIOExceptionWhenFileIdExceeds50BytesWithoutNullTerminator() {
            final byte[] oversizedFileId = new byte[60];
            Arrays.fill(oversizedFileId, (byte) 'A');

            assertThatThrownBy(() -> createStream(oversizedFileId))
                    .isInstanceOf(IOException.class)
                    .hasMessage("Failed to find null-byte delimiter within 50 byte(s)");
        }
    }

    @Nested
    class ReadByteGoodCaseTests {

        @Test
        void shouldReadSingleByte() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(0x7F));

            assertThat(stream.readByte()).isEqualTo((byte) 0x7F);
        }
    }

    @Nested
    class ReadByteBadCaseTests {

        @Test
        void shouldThrowEOFExceptionWhenNoByteIsAvailable() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(new byte[0]);

            assertThatThrownBy(stream::readByte)
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Unexpected end of file while reading byte");
        }
    }

    @Nested
    class ReadMultiByteNumberGoodCaseTests {

        @Test
        void shouldReadShortValueInBigEndianOrder() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(0x01, 0x02));

            assertThat(stream.readShort()).isEqualTo((short) 0x0102);
        }

        @Test
        void shouldReadIntValueInBigEndianOrder() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(intBytes(0x12345678));

            assertThat(stream.readInt()).isEqualTo(0x12345678);
        }

        @Test
        void shouldReadLongValueInBigEndianOrder() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(
                    bytes(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00));

            assertThat(stream.readLong()).isEqualTo(0x0000000100000000L);
        }

        @Test
        void shouldReadIdentifierUsingConfiguredIdentifierSize() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 8);
            final byte[] identifierBytes = bytes(0, 0, 0, 0, 0, 0, 0, 42);
            final HprofInputStream stream = createStream(concat(header, identifierBytes));

            assertThat(stream.readIdentifier()).isEqualTo(42L);
        }
    }

    @Nested
    class ReadMultiByteNumberBadCaseTests {

        @Test
        void shouldThrowEOFExceptionWhenNotEnoughBytesForShort() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(0x01));

            assertThatThrownBy(stream::readShort)
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Expected to read 2 byte(s) from stream but only found 1");
        }

        @Test
        void shouldThrowEOFExceptionWhenNotEnoughBytesForInt() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(0x01, 0x02));

            assertThatThrownBy(stream::readInt)
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Expected to read 4 byte(s) from stream but only found 2");
        }

        @Test
        void shouldThrowEOFExceptionWhenNotEnoughBytesForLong() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(0x01, 0x02, 0x03));

            assertThatThrownBy(stream::readLong)
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Expected to read 8 byte(s) from stream but only found 3");
        }

        @Test
        void shouldThrowEOFExceptionWhenNotEnoughBytesForIdentifier() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 8);
            final HprofInputStream stream = createStream(concat(header, bytes(1, 2, 3)));

            assertThatThrownBy(stream::readIdentifier)
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Expected to read 8 byte(s) from stream but only found 3");
        }
    }

    @Nested
    class ReadBytesGoodCaseTests {

        @Test
        void shouldReadExactNumberOfRequestedBytes() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(10, 20, 30, 40));

            final byte[] result = stream.read(4);

            assertThat(result).containsExactly(bytes(10, 20, 30, 40));
        }

        @Test
        void shouldReturnEmptyArrayWhenRequestingZeroBytes() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(10, 20));

            final byte[] result = stream.read(0);

            assertThat(result).isEmpty();
        }
    }

    @Nested
    class ReadBytesBadCaseTests {

        @Test
        void shouldThrowEOFExceptionWhenFewerBytesAvailableThanRequested() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(1, 2));

            assertThatThrownBy(() -> stream.read(5))
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Expected to read 5 byte(s) from stream but only found 2");
        }
    }

    @Nested
    class ReadStringGoodCaseTests {

        @Test
        void shouldReadNullTerminatedStringWithoutTrailingNullByte() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(nullTerminatedString("Hello"));

            assertThat(stream.readString(10)).isEqualTo("Hello");
        }

        @Test
        void shouldReadEmptyStringWhenNullByteIsFirstByte() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(0));

            assertThat(stream.readString(10)).isEmpty();
        }

        @Test
        void shouldReadStringOfExactlyMaxBytesToReadLength() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(nullTerminatedString("abc"));

            assertThat(stream.readString(3)).isEqualTo("abc");
        }
    }

    @Nested
    class ReadStringBadCaseTests {

        @Test
        void shouldThrowEOFExceptionWhenStreamEndsBeforeNullByteIsFound() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes('a', 'b', 'c'));

            assertThatThrownBy(() -> stream.readString(10))
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Unexpected end of file while reading string");
        }

        @Test
        void shouldThrowIOExceptionWhenNoNullByteFoundWithinMaxBytesToRead() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes('a', 'b', 'c', 'd'));

            assertThatThrownBy(() -> stream.readString(3))
                    .isInstanceOf(IOException.class)
                    .hasMessage("Failed to find null-byte delimiter within 3 byte(s)");
        }
    }

    @Nested
    class SkipGoodCaseTests {

        @Test
        void shouldSkipRequestedNumberOfBytesAndAdvancePosition() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(1, 2, 3, 4, 5));

            stream.skip(3);

            assertThat(stream.readByte()).isEqualTo((byte) 4);
        }

        @Test
        void shouldDoNothingWhenBytesToSkipIsZero() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(9));
            final long bytesReadBefore = stream.getBytesReadInTotal();

            stream.skip(0);

            assertThat(stream.getBytesReadInTotal()).isEqualTo(bytesReadBefore);
            assertThat(stream.readByte()).isEqualTo((byte) 9);
        }

        @Test
        void shouldDoNothingWhenBytesToSkipIsNegative() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(9));
            final long bytesReadBefore = stream.getBytesReadInTotal();

            stream.skip(-5);

            assertThat(stream.getBytesReadInTotal()).isEqualTo(bytesReadBefore);
            assertThat(stream.readByte()).isEqualTo((byte) 9);
        }

        @Test
        void shouldSkipExactSizesForConvenienceMethods() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(
                    concat(new byte[1], new byte[2], new byte[4], new byte[8], bytes(77)));

            stream.skipByte();
            stream.skipShort();
            stream.skipInt();
            stream.skipLong();

            assertThat(stream.readByte()).isEqualTo((byte) 77);
        }

        @Test
        void shouldSkipIdentifierUsingConfiguredIdentifierSize() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final HprofInputStream stream = createStream(concat(header, new byte[4], bytes(55)));

            stream.skipIdentifier();

            assertThat(stream.readByte()).isEqualTo((byte) 55);
        }
    }

    @Nested
    class SkipBadCaseTests {

        @Test
        void shouldThrowEOFExceptionWhenNotEnoughBytesToSkip() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(bytes(1, 2));

            assertThatThrownBy(() -> stream.skip(5))
                    .isInstanceOf(EOFException.class)
                    .hasMessage("Unexpected end of file, expected to read 5 byte(s) but only found 2");
        }
    }

    @Nested
    class BytesReadInTotalTests {

        @Test
        void shouldIncrementAfterEachReadOperation() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final HprofInputStream stream = createStream(concat(header, bytes(1, 2, 3)));

            assertThat(stream.getBytesReadInTotal()).isEqualTo(header.length);

            stream.readByte();

            assertThat(stream.getBytesReadInTotal()).isEqualTo(header.length + 1);
        }
    }

    @Nested
    class ByteArrayToNumberGoodCaseTests {

        @Test
        void shouldConvertEmptyByteArrayToZero() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(new byte[0]);

            assertThat(stream.byteArrayToNumber(new byte[0])).isZero();
        }

        @Test
        void shouldConvertSingleByteUsingUnsignedInterpretation() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(new byte[0]);

            assertThat(stream.byteArrayToNumber(bytes(0xFF))).isEqualTo(255L);
        }

        @Test
        void shouldConvertMultiByteArrayInBigEndianOrder() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(new byte[0]);

            assertThat(stream.byteArrayToNumber(bytes(0x01, 0x00))).isEqualTo(256L);
        }

        @Test
        void shouldConvertEightFullByteArrayToNegativeOneWhenAllBitsSet() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(new byte[0]);

            final byte[] allBitsSet = bytes(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF);

            assertThat(stream.byteArrayToNumber(allBitsSet)).isEqualTo(-1L);
        }
    }

    @Nested
    class ByteArrayToNumberBadCaseTests {

        @Test
        void shouldThrowIOExceptionWhenByteArrayExceedsEightBytes() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(new byte[0]);

            final byte[] tooLong = new byte[9];

            assertThatThrownBy(() -> stream.byteArrayToNumber(tooLong))
                    .isInstanceOf(IOException.class)
                    .hasMessage("Byte array of size 9 cannot be converted to a numeric value, 8 bytes are the limit");
        }
    }

    @Nested
    class NextRecordGoodCaseTests {

        @Test
        void shouldReturnNullAtEndOfFile() throws Exception {
            final HprofInputStream stream = createStreamWithPayload(new byte[0]);

            assertThat(stream.nextRecord()).isNull();
        }

        @Test
        void shouldReturnStandardTopLevelRecordWithCorrectMetadata() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final byte[] payload = topLevelRecord(TopLevelRecordType.HPROF_UTF8.getTag(), 123);
            final HprofInputStream stream = createStream(concat(header, payload));

            final HprofRecord record = stream.nextRecord();

            assertThat(record).isNotNull();
            assertThat(record.getRecordType()).isEqualTo(TopLevelRecordType.HPROF_UTF8);
            assertThat(record.getBodySize()).isEqualTo(123);
            // startPos is captured in nextRecord() after readRawByte() already incremented
            // bytesReadInTotal for the tag byte, so it points one byte past the record's tag.
            assertThat(record.getStartPos()).isEqualTo(header.length + 1);
        }

        @Test
        void shouldEnterSubRecordAreaOnHeapDumpSegmentStartAndParseSingleByteSubRecords() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final byte[] payload = concat(
                    topLevelRecord(TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT.getTag(), 50),
                    subLevelRecord(SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL.getTag()));
            final HprofInputStream stream = createStream(concat(header, payload));

            final HprofRecord dumpSegmentStart = stream.nextRecord();
            assertThat(dumpSegmentStart.getRecordType()).isEqualTo(TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT);

            final HprofRecord subRecord = stream.nextRecord();
            assertThat(subRecord.getRecordType()).isEqualTo(SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL);
            assertThat(subRecord.getBodySize()).isZero();
        }

        @Test
        void shouldExitSubRecordAreaOnHeapDumpEndAndResumeTopLevelParsing() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final byte[] payload = concat(
                    topLevelRecord(TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT.getTag(), 10),
                    topLevelRecord(TopLevelRecordType.HPROF_HEAP_DUMP_END.getTag(), 0),
                    topLevelRecord(TopLevelRecordType.HPROF_HEAP_SUMMARY.getTag(), 7));
            final HprofInputStream stream = createStream(concat(header, payload));

            stream.nextRecord();
            stream.nextRecord();

            final HprofRecord nextTopLevelRecord = stream.nextRecord();
            assertThat(nextTopLevelRecord.getRecordType()).isEqualTo(TopLevelRecordType.HPROF_HEAP_SUMMARY);
            assertThat(nextTopLevelRecord.getBodySize()).isEqualTo(7);
        }
    }

    @Nested
    class NextRecordBadCaseTests {

        @Test
        void shouldThrowIOExceptionForUnknownTopLevelTag() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final byte[] payload = topLevelRecord((byte) 0x99, 0);
            final HprofInputStream stream = createStream(concat(header, payload));

            assertThatThrownBy(stream::nextRecord)
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("Unknown toplevel record type")
                    .hasMessageContaining("0x99");
        }

        @Test
        void shouldThrowIOExceptionForUnknownSubLevelTagWithinSubRecordArea() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final byte[] payload = concat(
                    topLevelRecord(TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT.getTag(), 10),
                    subLevelRecord((byte) 0x50));
            final HprofInputStream stream = createStream(concat(header, payload));

            stream.nextRecord();

            assertThatThrownBy(stream::nextRecord)
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("Unknown sublevel record type")
                    .hasMessageContaining("0x50");
        }
    }

    @Nested
    class CloseTests {

        @Test
        void shouldCloseUnderlyingStreamExactlyOnce() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final InputStream spyStream = spy(new ByteArrayInputStream(header));
            final HprofInputStream stream = new HprofInputStream(spyStream, 1024);

            stream.close();

            verify(spyStream, times(1)).close();
        }

        @Test
        void shouldPropagateIOExceptionWhenUnderlyingStreamFailsToClose() throws Exception {
            final byte[] header = validHeader("JAVA PROFILE 1.0.2", 4);
            final InputStream spyStream = spy(new ByteArrayInputStream(header));
            doThrow(new IOException("disk failure")).when(spyStream).close();
            final HprofInputStream stream = new HprofInputStream(spyStream, 1024);

            assertThatThrownBy(stream::close)
                    .isInstanceOf(IOException.class)
                    .hasMessage("disk failure");
        }
    }

    @Nested
    class ClearTests {

        private static final int HEADER_SIZE = "JAVA PROFILE 1.0.2".length() + 1 + 4 + 8;

        private HprofTestDumpBuilder dumpWithSubRecords() {
            return new HprofTestDumpBuilder()
                    .utf8(1L, "first")
                    .heapDumpSegment(
                            HprofTestDumpBuilder.gcRootUnknown(10L),
                            HprofTestDumpBuilder.intArrayDump(20L, 1, 2, 3))
                    .heapDumpEnd();
        }

        /** Reads all records of a dump created by {@link #dumpWithSubRecords()}, skipping each record body. */
        private List<RecordType> readAllRecordTypes(final HprofInputStream stream) throws IOException {
            final List<RecordType> recordTypes = new ArrayList<>();
            HprofRecord record;
            while ((record = stream.nextRecord()) != null) {
                recordTypes.add(record.getRecordType());
                if (record.isType(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN)) {
                    stream.skipIdentifier();
                } else if (record.isType(SubLevelRecordType.HPROF_GC_PRIM_ARRAY_DUMP)) {
                    stream.skip(stream.getIdentifierSize() + 4 + 4 + 1 + 3 * 4);
                } else if (!record.isType(TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT)) { // Sub-records follow directly.
                    stream.skip(record.getBodySize());
                }
            }
            return recordTypes;
        }

        @Test
        void shouldReadWholeDumpAgainWithIdenticalResultAfterClear() throws Exception {
            final HprofTestDumpBuilder dump = dumpWithSubRecords();

            try (HprofInputStream stream = dump.toInputStream()) {
                final List<RecordType> firstPass = readAllRecordTypes(stream);
                assertThat(stream.getBytesReadInTotal()).isEqualTo(dump.build().length);

                stream.clear();

                assertThat(stream.getBytesReadInTotal()).isEqualTo(HEADER_SIZE);
                assertThat(stream.getFileId()).isEqualTo("JAVA PROFILE 1.0.2");
                assertThat(stream.getIdentifierSize()).isEqualTo(HprofTestDumpBuilder.IDENTIFIER_SIZE);

                final List<RecordType> secondPass = readAllRecordTypes(stream);
                assertThat(secondPass).isEqualTo(firstPass).containsExactly(
                        TopLevelRecordType.HPROF_UTF8,
                        TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT,
                        SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN,
                        SubLevelRecordType.HPROF_GC_PRIM_ARRAY_DUMP,
                        TopLevelRecordType.HPROF_HEAP_DUMP_END);
                assertThat(stream.getBytesReadInTotal()).isEqualTo(dump.build().length);
            }
        }

        @Test
        void shouldResetSubRecordStateWhenClearedWithinHeapDumpSegment() throws Exception {
            try (HprofInputStream stream = dumpWithSubRecords().toInputStream()) {
                assertThat(stream.nextRecord().getRecordType()).isEqualTo(TopLevelRecordType.HPROF_UTF8);
                stream.skip(4 + "first".length());
                assertThat(stream.nextRecord().getRecordType()).isEqualTo(TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT);
                assertThat(stream.nextRecord().getRecordType()).isEqualTo(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN);

                stream.clear();

                // Tag 0x01 must be read as top-level HPROF_UTF8 again, not as sub-level HPROF_GC_ROOT_JNI_GLOBAL.
                final HprofRecord record = stream.nextRecord();
                assertThat(record.getRecordType()).isEqualTo(TopLevelRecordType.HPROF_UTF8);
                assertThat(record.getBodySize()).isEqualTo(4 + "first".length());
            }
        }

        @Test
        void shouldResetFileBasedStreamAndDiscardBufferedData(@TempDir final Path tempDir) throws Exception {
            final HprofTestDumpBuilder dump = dumpWithSubRecords();
            final Path file = tempDir.resolve("dump.hprof");
            Files.write(file, dump.build());

            // A buffer smaller than the file forces several refills, and stale buffer content must be discarded on clear.
            try (HprofInputStream stream = new HprofInputStream(new FileInputStream(file.toFile()), 16)) {
                final List<RecordType> firstPass = readAllRecordTypes(stream);

                stream.clear();

                assertThat(stream.getBytesReadInTotal()).isEqualTo(HEADER_SIZE);
                assertThat(readAllRecordTypes(stream)).isEqualTo(firstPass);
                assertThat(stream.getBytesReadInTotal()).isEqualTo(dump.build().length);
            }
        }

        @Test
        void shouldResetFileBasedStreamWhenClearedInTheMiddle(@TempDir final Path tempDir) throws Exception {
            final HprofTestDumpBuilder dump = dumpWithSubRecords();
            final Path file = tempDir.resolve("dump.hprof");
            Files.write(file, dump.build());

            try (HprofInputStream stream = new HprofInputStream(new FileInputStream(file.toFile()), 1024)) {
                // The whole file is in the buffer already, while only the first record header has been consumed.
                assertThat(stream.nextRecord().getRecordType()).isEqualTo(TopLevelRecordType.HPROF_UTF8);

                stream.clear();

                assertThat(readAllRecordTypes(stream)).hasSize(5).startsWith(TopLevelRecordType.HPROF_UTF8);
                assertThat(stream.getBytesReadInTotal()).isEqualTo(dump.build().length);
            }
        }

        @Test
        void shouldBeRepeatable() throws Exception {
            try (HprofInputStream stream = dumpWithSubRecords().toInputStream()) {
                final List<RecordType> firstPass = readAllRecordTypes(stream);

                for (int i = 0; i < 3; i++) {
                    stream.clear();
                    assertThat(readAllRecordTypes(stream)).isEqualTo(firstPass);
                }
            }
        }

        @Test
        void shouldThrowExceptionForStreamThatCannotBeReset() throws Exception {
            final InputStream nonResettableStream =
                    new BufferedInputStream(new ByteArrayInputStream(dumpWithSubRecords().build()));

            try (HprofInputStream stream = new HprofInputStream(nonResettableStream, 1024)) {
                assertThatThrownBy(stream::clear)
                        .isInstanceOf(IOException.class)
                        .hasMessageContaining("cannot be reset");
            }
        }

        @Test
        void shouldThrowExceptionWhenFileHeaderChangedSinceOpening(@TempDir final Path tempDir) throws Exception {
            final Path file = tempDir.resolve("dump.hprof");
            Files.write(file, dumpWithSubRecords().build());

            try (HprofInputStream stream = new HprofInputStream(new FileInputStream(file.toFile()), 1024)) {
                // Rewrite the file in place with a different identifier size.
                Files.write(file, concat(validHeader("JAVA PROFILE 1.0.2", 8), new byte[16]));

                assertThatThrownBy(stream::clear)
                        .isInstanceOf(IOException.class)
                        .hasMessageContaining("header has changed");
            }
        }
    }
}
