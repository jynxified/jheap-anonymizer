package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * The header written by the constructor (file ID, identifier size, timestamp) always occupies
 * {@link #HEADER_LENGTH} bytes for the fixed {@link #FILE_ID}/{@link #DEFAULT_IDENTIFIER_SIZE} used throughout
 * these tests. Rather than resetting the sink between the constructor call and the operation under test (which
 * would NOT discard already-buffered-but-not-yet-flushed header bytes and corrupt the assertions), every test
 * inspects the full output and strips off exactly {@code HEADER_LENGTH} leading bytes.
 */
@ExtendWith(MockitoExtension.class)
class HprofOutputStreamTest {

    private static final String FILE_ID = "H";
    private static final int DEFAULT_IDENTIFIER_SIZE = 4;
    private static final int HEADER_LENGTH = FILE_ID.length() + 1 + 4 + 8; // fileId + '\0' + identifierSize + timestamp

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

    private static byte[] shortBytes(final short value) {
        return bytes((value >>> 8) & 0xFF, value & 0xFF);
    }

    private static byte[] intBytes(final int value) {
        return bytes((value >>> 24) & 0xFF, (value >>> 16) & 0xFF, (value >>> 8) & 0xFF, value & 0xFF);
    }

    private static byte[] longBytes(final long value) {
        final byte[] result = new byte[8];
        for (int i = 0, j = 56; i < 8; i++, j -= 8) {
            result[i] = (byte) ((value >> j) & 0xFF);
        }
        return result;
    }

    private static byte[] identifierBytes(final long value, final int identifierSize) {
        final byte[] result = new byte[identifierSize];
        for (int i = 0, j = (identifierSize * 8) - 8; i < identifierSize; i++, j -= 8) {
            result[i] = (byte) ((value >> j) & 0xFF);
        }
        return result;
    }

    private static byte[] nullTerminatedString(final String text) {
        final byte[] textBytes = text.getBytes(StandardCharsets.UTF_8);
        final byte[] result = new byte[textBytes.length + 1];
        System.arraycopy(textBytes, 0, result, 0, textBytes.length);
        result[textBytes.length] = 0;
        return result;
    }

    private static long decodeNumber(final byte[] array) {
        long result = 0;
        for (final byte b : array) {
            result = (result << 8) | (b & 0xFF);
        }
        return result;
    }

    /**
     * Strips the fixed-size constructor header off the given fully-flushed stream output, leaving only the
     * bytes written by whatever operation ran after construction.
     */
    private static byte[] tailAfterHeader(final byte[] fullOutput) {
        return Arrays.copyOfRange(fullOutput, HEADER_LENGTH, fullOutput.length);
    }

    @Nested
    class ConstructorGoodCaseTests {

        @Test
        void shouldWriteFileIdAsNullTerminatedStringAtStartOfStream() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, "JAVA PROFILE 1.0.2", 4)) {
                // no additional writes
            }

            final byte[] expectedPrefix = nullTerminatedString("JAVA PROFILE 1.0.2");
            assertThat(Arrays.copyOfRange(raw.toByteArray(), 0, expectedPrefix.length)).isEqualTo(expectedPrefix);
        }

        @Test
        void shouldWriteEmptyFileIdAsSingleNullByte() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, "", 4)) {
                // no additional writes
            }

            assertThat(Arrays.copyOfRange(raw.toByteArray(), 0, 1)).isEqualTo(new byte[] { 0 });
        }

        @Test
        void shouldWriteIdentifierSizeAsFourByteIntegerAfterFileId() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final String fileId = "JAVA PROFILE 1.0.2";

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, fileId, 8)) {
                // no additional writes
            }

            final int offset = fileId.length() + 1;
            assertThat(Arrays.copyOfRange(raw.toByteArray(), offset, offset + 4)).isEqualTo(intBytes(8));
        }

        @Test
        void shouldWriteCurrentTimestampAsEightByteLongAfterIdentifierSize() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final String fileId = "JAVA PROFILE 1.0.2";

            final long beforeConstruction = System.currentTimeMillis();
            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, fileId, 4)) {
                // no additional writes
            }
            final long afterConstruction = System.currentTimeMillis();

            final int offset = fileId.length() + 1 + 4;
            final long writtenTimestamp = decodeNumber(Arrays.copyOfRange(raw.toByteArray(), offset, offset + 8));

            assertThat(writtenTimestamp).isBetween(beforeConstruction, afterConstruction);
        }

        @Test
        void shouldWriteCompleteHeaderOfExpectedTotalLength() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final String fileId = "JAVA PROFILE 1.0.2";

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, fileId, 4)) {
                // no additional writes
            }

            assertThat(raw.toByteArray()).hasSize(fileId.length() + 1 + 4 + 8);
        }
    }

    @Nested
    class ConstructorBadCaseTests {

        @Test
        void shouldThrowNullPointerExceptionWhenFileIdIsNull() {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            assertThatThrownBy(() -> new HprofOutputStream(raw, 1024, null, 4))
                    .isInstanceOf(NullPointerException.class);
        }

        @Test
        void shouldPropagateIOExceptionWhenUnderlyingStreamFailsDuringHeaderWrite() throws Exception {
            final OutputStream failingStream = mock(OutputStream.class);
            // A 1-byte internal buffer forces BufferedOutputStream to write the (larger) file-ID chunk
            // directly through to the underlying stream instead of buffering it, guaranteeing the stub
            // below is actually exercised during construction.
            doThrow(new IOException("disk full")).when(failingStream).write(any(byte[].class), anyInt(), anyInt());

            assertThatThrownBy(() -> new HprofOutputStream(failingStream, 1, "JAVA PROFILE 1.0.2", 4))
                    .isInstanceOf(IOException.class)
                    .hasMessage("disk full");
        }
    }

    @Nested
    class WriteStringGoodCaseTests {

        @Test
        void shouldWriteUtf8BytesFollowedByNullTerminator() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeString("hello");
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(nullTerminatedString("hello"));
        }

        @Test
        void shouldWriteEmptyStringAsSingleNullByte() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeString("");
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(new byte[] { 0 });
        }
    }

    @Nested
    class WriteStringBadCaseTests {

        @Test
        void shouldThrowNullPointerExceptionWhenValueIsNull() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                assertThatThrownBy(() -> stream.writeString(null))
                        .isInstanceOf(NullPointerException.class);
            }
        }
    }

    @Nested
    class WriteByteGoodCaseTests {

        @ParameterizedTest(name = "value={0}")
        @ValueSource(bytes = { 0, 1, -1, Byte.MAX_VALUE, Byte.MIN_VALUE })
        void shouldWriteSingleByteUnchanged(final byte value) throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeByte(value);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).containsExactly(value);
        }
    }

    @Nested
    class WriteShortGoodCaseTests {

        @ParameterizedTest(name = "value={0}")
        @ValueSource(shorts = { 0, 1, -1, Short.MAX_VALUE, Short.MIN_VALUE, 0x1234 })
        void shouldWriteValueAsTwoBigEndianBytes(final short value) throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeShort(value);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(shortBytes(value));
        }
    }

    @Nested
    class WriteIntGoodCaseTests {

        @ParameterizedTest(name = "value={0}")
        @ValueSource(ints = { 0, 1, -1, Integer.MAX_VALUE, Integer.MIN_VALUE, 0x12345678 })
        void shouldWriteValueAsFourBigEndianBytes(final int value) throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeInt(value);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(intBytes(value));
        }
    }

    @Nested
    class WriteLongGoodCaseTests {

        @ParameterizedTest(name = "value={0}")
        @ValueSource(longs = { 0L, 1L, -1L, Long.MAX_VALUE, Long.MIN_VALUE, 0x123456789ABCDEFL })
        void shouldWriteValueAsEightBigEndianBytes(final long value) throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeLong(value);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(longBytes(value));
        }
    }

    @Nested
    class WriteIdentifierGoodCaseTests {

        @Test
        void shouldWriteValueAsFourBytesWhenIdentifierSizeIsFour() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, 4)) {
                stream.writeIdentifier(0x11223344L);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(identifierBytes(0x11223344L, 4));
        }

        @Test
        void shouldWriteValueAsEightBytesWhenIdentifierSizeIsEight() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, 8)) {
                stream.writeIdentifier(0x1122334455667788L);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(identifierBytes(0x1122334455667788L, 8));
        }

        @Test
        void shouldWriteZeroIdentifierCorrectly() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, 4)) {
                stream.writeIdentifier(0L);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(new byte[4]);
        }
    }

    @Nested
    class WriteIdentifierBadCaseTests {

        @Test
        void shouldSilentlyTruncateValuesThatDoNotFitIntoAFourByteIdentifierSize() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            // A value exceeding 32 bits cannot be represented with identifierSize=4; the implementation
            // truncates it instead of throwing, which can silently corrupt object references.
            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, 4)) {
                stream.writeIdentifier(0x1_0000_0001L);
            }

            final byte[] written = tailAfterHeader(raw.toByteArray());
            assertThat(written).isEqualTo(identifierBytes(0x1_0000_0001L, 4));
            assertThat(written).isNotEqualTo(longBytes(0x1_0000_0001L));
        }
    }

    @Nested
    class WriteByteArrayGoodCaseTests {

        @Test
        void shouldWriteExactBytesUnchanged() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final byte[] payload = bytes(1, 2, 3, 4, 5);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.write(payload);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(payload);
        }

        @Test
        void shouldWriteEmptyArrayAsNoOp() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.write(new byte[0]);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEmpty();
        }
    }

    @Nested
    class WriteByteArrayBadCaseTests {

        @Test
        void shouldThrowNullPointerExceptionWhenBufferIsNull() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                assertThatThrownBy(() -> stream.write((byte[]) null))
                        .isInstanceOf(NullPointerException.class);
            }
        }
    }

    @Nested
    class WriteByteArrayWithOffsetAndLengthGoodCaseTests {

        @Test
        void shouldWriteOnlyTheRequestedSubsetOfTheArray() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final byte[] payload = bytes(1, 2, 3, 4, 5);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.write(payload, 1, 3);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(bytes(2, 3, 4));
        }

        @Test
        void shouldWriteNothingWhenLengthIsZero() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final byte[] payload = bytes(1, 2, 3);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.write(payload, 0, 0);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEmpty();
        }
    }

    @Nested
    class WriteByteArrayWithOffsetAndLengthBadCaseTests {

        @Test
        void shouldThrowIndexOutOfBoundsExceptionWhenLengthExceedsArrayBounds() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final byte[] payload = bytes(1, 2, 3);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                assertThatThrownBy(() -> stream.write(payload, 1, 10))
                        .isInstanceOf(IndexOutOfBoundsException.class);
            }
        }

        @Test
        void shouldThrowIndexOutOfBoundsExceptionWhenOffsetIsNegative() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final byte[] payload = bytes(1, 2, 3);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                assertThatThrownBy(() -> stream.write(payload, -1, 2))
                        .isInstanceOf(IndexOutOfBoundsException.class);
            }
        }
    }

    @Nested
    class WriteRecordGoodCaseTests {

        @Test
        void shouldWriteTagPlusTimestampPlusBodySizeForTopLevelRecord() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 123, 0L);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeRecord(record);
            }

            final byte[] expected = concat(
                    bytes(TopLevelRecordType.HPROF_UTF8.getTag()),
                    intBytes(0),
                    intBytes(123));
            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(expected);
        }

        @Test
        void shouldWriteOnlyTagForSubLevelRecord() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final HprofRecord record = new HprofRecord(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN, 0, 0L);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                stream.writeRecord(record);
            }

            assertThat(tailAfterHeader(raw.toByteArray())).isEqualTo(bytes(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN.getTag()));
        }
    }

    @Nested
    class WriteRecordBadCaseTests {

        @Test
        void shouldThrowNullPointerExceptionWhenRecordIsNull() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                assertThatThrownBy(() -> stream.writeRecord(null))
                        .isInstanceOf(NullPointerException.class);
            }
        }

        @Test
        void shouldThrowNullPointerExceptionWhenRecordTypeIsNull() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final HprofRecord record = new HprofRecord(null, 0, 0L);

            try (final HprofOutputStream stream = new HprofOutputStream(raw, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE)) {
                assertThatThrownBy(() -> stream.writeRecord(record))
                        .isInstanceOf(NullPointerException.class);
            }
        }
    }

    @Nested
    class CloseGoodCaseTests {

        @Test
        void shouldFlushBeforeClosingUnderlyingStream() throws Exception {
            final OutputStream spyStream = spy(new ByteArrayOutputStream());
            final HprofOutputStream stream = new HprofOutputStream(spyStream, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE);

            stream.close();

            // outputStream.close() delegates to FilterOutputStream#close(), which itself calls flush() once more
            // before closing, so flush() is observed at least once (not exactly once) ahead of the single close().
            final InOrder inOrder = inOrder(spyStream);
            inOrder.verify(spyStream, atLeastOnce()).flush();
            inOrder.verify(spyStream, times(1)).close();
        }

        @Test
        void shouldFlushBufferedHeaderDataToUnderlyingStreamOnClose() throws Exception {
            final ByteArrayOutputStream raw = new ByteArrayOutputStream();
            final HprofOutputStream stream = new HprofOutputStream(raw, 1024, "JAVA PROFILE 1.0.2", 4);

            assertThat(raw.toByteArray()).isEmpty(); // still buffered, nothing written through yet

            stream.close();

            assertThat(raw.toByteArray()).isNotEmpty();
        }
    }

    @Nested
    class CloseBadCaseTests {

        @Test
        void shouldPropagateIOExceptionWhenUnderlyingStreamFailsToFlush() throws Exception {
            final OutputStream spyStream = spy(new ByteArrayOutputStream());
            doThrow(new IOException("flush failure")).when(spyStream).flush();
            final HprofOutputStream stream = new HprofOutputStream(spyStream, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE);

            assertThatThrownBy(stream::close)
                    .isInstanceOf(IOException.class)
                    .hasMessage("flush failure");
        }

        @Test
        void shouldPropagateIOExceptionWhenUnderlyingStreamFailsToClose() throws Exception {
            final OutputStream spyStream = spy(new ByteArrayOutputStream());
            doThrow(new IOException("close failure")).when(spyStream).close();
            final HprofOutputStream stream = new HprofOutputStream(spyStream, 1024, FILE_ID, DEFAULT_IDENTIFIER_SIZE);

            assertThatThrownBy(stream::close)
                    .isInstanceOf(IOException.class)
                    .hasMessage("close failure");

            verify(spyStream, times(1)).close();
        }
    }
}
