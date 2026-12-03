package hack.jynxified.jheap_anonymizer.app;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Input stream for reading heap dump files in HPROF format.
 */
public class HprofInputStream implements AutoCloseable {

    private static final String HPROF_FILE_ID = "JAVA PROFILE";

    private final InputStream sourceStream;
    private BufferedInputStream inputStream;

    private final int bufferSize;
    private final String fileId;
    private final int identifierSize;

    private boolean isWithinSubRecordArea = false;
    private long bytesReadInTotal = 0;

    /**
     * Creates a new instance of the class.
     *
     * @param stream the original stream to be used for reading; to support {@link #clear()}, it must be either a
     *        {@link FileInputStream} or a {@link ByteArrayInputStream} positioned at the start of the dump
     * @param bufferSize the size of the read buffer to use; a buffer size of about 1 MB
     *        is recommended to significantly increase performance, especially with large dumps
     * @throws IOException if the source file is not a valid heap dump file or contains errors
     */
    public HprofInputStream(final InputStream stream, final int bufferSize) throws IOException {

        sourceStream = stream;
        inputStream = new BufferedInputStream(stream, bufferSize);

        this.bufferSize = bufferSize;

        // Read the file identifier (must end with a null byte). If it exceeds 50 characters,
        // only the first 50 bytes are checked to prevent buffer overflows.
        fileId = readString(50);
        if (!fileId.startsWith(HPROF_FILE_ID)) {
            throw new IOException("File is not a valid Java HPROF heap dump file");
        }

        // Determine byte size of object references (4 bytes on 32-bit or compressed OOPs; 8 bytes on 64-bit).
        identifierSize = readInt();
        if (identifierSize < 1) {
            throw new IOException("File contains invalid identifier size of " + identifierSize + " byte(s)");
        }

        skip(8); // Creation timestamp (Hi/Lo word)
    }

    /**
     * Resets the stream to the start of the heap dump, so that the entire dump can be read again from the beginning.
     * Afterwards, the stream is in the same state as directly after construction: the file header has been read,
     * {@link #nextRecord()} returns the first record, and {@link #getBytesReadInTotal()} only counts the header bytes.
     *
     * @throws IOException if the underlying stream cannot be reset (only {@link FileInputStream} and
     *         {@link ByteArrayInputStream} are supported), or if the file header can no longer be read or has changed
     */
    public void clear() throws IOException {

        if (sourceStream instanceof FileInputStream fileStream) {
            fileStream.getChannel().position(0);
        } else if (sourceStream instanceof ByteArrayInputStream byteArrayStream) {
            byteArrayStream.reset(); // Returns to the mark, which is the initial position unless mark() was called.
        } else {
            throw new IOException("Stream of type " + sourceStream.getClass().getName() + " cannot be reset");
        }

        // Discard all data already buffered from the previous position.
        inputStream = new BufferedInputStream(sourceStream, bufferSize);
        bytesReadInTotal = 0;
        isWithinSubRecordArea = false;

        final String currentFileId = readString(50);
        final int currentIdentifierSize = readInt();
        if (!fileId.equals(currentFileId) || identifierSize != currentIdentifierSize) {
            throw new IOException("File header has changed since the stream was opened");
        }

        skip(8); // Creation timestamp (Hi/Lo word)
    }

    /**
     * Returns the header information of the next dump segment from the source file. This can be
     * either a top-level record or a sub-level record. Both record types are handled identically,
     * with the body size of sub-level records always being 0 (decimal zero).
     *
     * @return the header information of the next dump segment from the source file, or {@code null}
     *         if the end of the dump has been reached
     * @throws IOException if an error occurs while reading data
     */
    public HprofRecord nextRecord() throws IOException {

        final int tag = readRawByte();
        if (tag == -1) {
            return null;
        }

        final long startPos = bytesReadInTotal;

        final boolean isDumpSegmentStart = 
                TopLevelRecordType.HPROF_HEAP_DUMP.getTag() == tag || TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT.getTag() == tag;
        final boolean isDumpSegmentEnd = 
                TopLevelRecordType.HPROF_HEAP_DUMP_END.getTag() == tag;
        
        RecordType recordType;
        int bodySize = 0;
        
        // A dump starting from version 1.0.2 can consist of multiple dump segments, starting with
        // HPROF_HEAP_DUMP_SEGMENT and ending with HPROF_HEAP_DUMP_END.
        if (!isWithinSubRecordArea || isDumpSegmentStart || isDumpSegmentEnd) {
            
            skipInt(); // Record timestamp
            
            bodySize = readInt();
            recordType = TopLevelRecordType.getEnumOf((byte) tag);
            
        } else {
            recordType = SubLevelRecordType.getEnumOf((byte) tag);
        }

        if (TopLevelRecordType.UNKNOWN.equals(recordType) || SubLevelRecordType.UNKNOWN.equals(recordType)) {
            throw new IOException(String.format("Unknown %slevel record type 0x%02X at file position %d", 
                    recordType.isSubRecord() ? "sub" : "top", tag, bytesReadInTotal));
        }
        
        if (isDumpSegmentStart) {
            isWithinSubRecordArea = true;
        } else if (isDumpSegmentEnd) {
            isWithinSubRecordArea = false;
        }

        return new HprofRecord(recordType, bodySize, startPos);
    }
    
    /**
     * Returns the ID of the heap dump file, which also includes the version string.
     *
     * @return the ID of the heap dump file
     */
    public String getFileId() {
        return fileId;
    }
    
    /**
     * Returns the size of object references in bytes.
     *
     * @return the size of object references in bytes
     */
    public int getIdentifierSize() {
        return identifierSize;
    }
    
    /**
     * Returns the total number of bytes read from the heap dump file so far.
     *
     * @return the total number of bytes read from the heap dump file
     */
    public long getBytesReadInTotal() {
        return bytesReadInTotal;
    }
    
    @Override
    public void close() throws Exception {
        inputStream.close();
    }

    /**
     * Reads a single raw unsigned byte or -1 on EOF.
     */
    private int readRawByte() throws IOException {
        final int value = inputStream.read();
        if (value != -1) {
            bytesReadInTotal++;
        }
        return value;
    }
    
    /**
     * Reads a single byte from the heap dump file.
     *
     * @return the read byte
     * @throws IOException if an error occurs while reading data or if EOF is reached
     */
    public byte readByte() throws IOException {
        final int value = readRawByte();
        if (value == -1) {
            throw new EOFException("Unexpected end of file while reading byte");
        }
        return (byte) value;
    }
    
    /**
     * Reads a 2-byte short value from the heap dump file.
     *
     * @return the read short value
     * @throws IOException if an error occurs while reading data
     */
    public short readShort() throws IOException {
        final byte[] byteArray = read(2);
        return (short) byteArrayToNumber(byteArray);
    }
    
    /**
     * Reads a 4-byte integer value from the heap dump file.
     *
     * @return the read integer value
     * @throws IOException if an error occurs while reading data
     */
    public int readInt() throws IOException {
        final byte[] byteArray = read(4);
        return (int) byteArrayToNumber(byteArray);
    }
    
    /**
     * Reads an 8-byte long value from the heap dump file.
     *
     * @return the read long value
     * @throws IOException if an error occurs while reading data
     */
    public long readLong() throws IOException {
        final byte[] byteArray = read(8);
        return byteArrayToNumber(byteArray);
    }
    
    /**
     * Reads an object reference from the heap dump file. The value is always returned as a 64-bit long,
     * but the actual size read depends on the identifier size stored in the dump.
     *
     * @return the read identifier
     * @throws IOException if an error occurs while reading data
     */
    public long readIdentifier() throws IOException {
        return byteArrayToNumber(read(identifierSize));
    }
    
    /**
     * Reads a specified number of bytes from the heap dump file.
     *
     * @param numBytesToRead the number of bytes to read
     * @return the read bytes as a byte array
     * @throws IOException if an error occurs while reading data, or if the number of bytes
     *         actually read does not match the requested amount
     */
    public byte[] read(final int numBytesToRead) throws IOException {

        final byte[] buffer = new byte[numBytesToRead];

        final int bytesRead = inputStream.readNBytes(buffer, 0, numBytesToRead);
        if (bytesRead != numBytesToRead) {
            throw new EOFException("Expected to read " + numBytesToRead + " byte(s) from stream but only found " + bytesRead);
        }

        bytesReadInTotal += bytesRead;

        return buffer;
    }
    
    /**
     * Reads a null-terminated string from the heap dump file.
     *
     * @param maxBytesToRead the maximum number of bytes to read; if no null byte is found
     *        within this limit, an exception is thrown
     * @return the read string without the trailing null byte
     * @throws IOException if an error occurs while reading data, or if the maximum byte limit
     *         is reached without finding a null-byte delimiter
     */
    public String readString(final int maxBytesToRead) throws IOException {
        
        final byte[] buffer = new byte[maxBytesToRead];
        
        int bytesRead = 0;
        while (true) {
            
            final int currentByte = inputStream.read();
            if (currentByte == -1) {
                throw new EOFException("Unexpected end of file while reading string");
            }
            if (currentByte == 0) {
                bytesReadInTotal++;
                break;
            }
            
            bytesRead++;
            bytesReadInTotal++;
            
            if (bytesRead > maxBytesToRead) {
                throw new IOException("Failed to find null-byte delimiter within " + maxBytesToRead + " byte(s)");
            }
            
            buffer[bytesRead - 1] = (byte) currentByte;
        }
        
        return new String(buffer, 0, bytesRead, StandardCharsets.UTF_8);
    }
    
    /**
     * Skips the specified number of bytes in the heap dump file.
     *
     * @param bytesToSkip the number of bytes to skip
     * @throws IOException if an error occurs while reading data
     */
    public void skip(final long bytesToSkip) throws IOException {
        
        if (bytesToSkip <= 0) {
            return;
        }
        
        final long skipBufferSize = Math.min(bytesToSkip, bufferSize);
        long bytesSkipped = 0;
        
        while (bytesSkipped < bytesToSkip) {
            
            final long remainingBytesToSkip = bytesToSkip - bytesSkipped;
            final long currentBytesToSkip = Math.min(remainingBytesToSkip, skipBufferSize);
            
            final byte[] currentBytesSkipped = inputStream.readNBytes((int) currentBytesToSkip);
            if (currentBytesSkipped.length == 0) {
                break;
            }
            
            bytesSkipped += currentBytesSkipped.length;
        }
        
        bytesReadInTotal += bytesSkipped;
        
        if (bytesSkipped < bytesToSkip) {
            throw new EOFException("Unexpected end of file, expected to read " + bytesToSkip + " byte(s) but only found " + bytesSkipped);
        }
    }
    
    /**
     * Skips a single byte in the heap dump file.
     *
     * @throws IOException if an error occurs while reading data
     */
    public void skipByte() throws IOException {
        skip(1);
    }

    /**
     * Skips a 2-byte short value in the heap dump file.
     *
     * @throws IOException if an error occurs while reading data
     */
    public void skipShort() throws IOException {
        skip(2);
    }

    /**
     * Skips a 4-byte integer value in the heap dump file.
     *
     * @throws IOException if an error occurs while reading data
     */
    public void skipInt() throws IOException {
        skip(4);
    }
    
    /**
     * Skips an 8-byte long value in the heap dump file.
     *
     * @throws IOException if an error occurs while reading data
     */
    public void skipLong() throws IOException {
        skip(8);
    }

    /**
     * Skips an object reference in the heap dump file. The number of bytes skipped depends on
     * the identifier size defined in the dump.
     *
     * @throws IOException if an error occurs while reading data
     */
    public void skipIdentifier() throws IOException {
        skip(identifierSize);
    }
    
    /**
     * Converts the given byte array into a numeric value.
     *
     * @param byteArray the byte array to convert into a numeric value; an empty array is permitted
     * @return the converted numeric value, or 0 (decimal zero) if the array was empty
     * @throws IOException if the given byte array exceeds 8 bytes in length, as values larger
     *         than 8 bytes exceed the limits of Java's largest primitive numeric type ({@code long})
     */
    protected long byteArrayToNumber(final byte[] byteArray) throws IOException {
        
        if (byteArray.length > 8) {
            throw new IOException(
                    String.format("Byte array of size %d cannot be converted to a numeric value, 8 bytes are the limit", byteArray.length));
        }
        
        long result = 0;
        for (int i = 0; i < byteArray.length; i++) {
            result = result << 8 | Byte.toUnsignedInt(byteArray[i]);
        }
        
        return result;
    }
}
