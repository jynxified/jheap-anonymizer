package hack.jynxified.jheap_anonymizer.app;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * <p>Output stream for writing heap dump files in HPROF format.</p>
 * <p><strong>Warning:</strong> This class is not thread-safe and must not be used in a multithreaded
 * context without proper external synchronization. Failure to do so may cause unpredictable effects,
 * resulting in corrupt data in the target file.</p>
 */
public class HprofOutputStream implements AutoCloseable {

    private final BufferedOutputStream outputStream;
    
    private final int identifierSize;
    private final byte[] numericBuffer;
    
    /**
     * Creates a new instance of the class. Upon invoking this constructor, the target stream is initialized
     * and written to with the heap dump file ID, identifier size, and a timestamp.
     *
     * @param stream the target output stream to write to
     * @param bufferSize the size of the write buffer to use; a buffer size of about 1 MB is
     *        recommended to significantly increase performance, especially with large dumps
     * @param fileId the ID of the heap dump file including the version string, written as an identifying header
     * @param identifierSize the size of object references in the dump in bytes
     * @throws IOException if an error occurs while initializing or writing to the output stream
     */
    public HprofOutputStream(final OutputStream stream, final int bufferSize, final String fileId, final int identifierSize)
            throws IOException {
        
        outputStream = new BufferedOutputStream(stream, bufferSize);
        
        this.identifierSize = identifierSize;
        
        // Reused buffer for converting numeric values into byte arrays to prevent allocating
        // many short-lived small arrays, optimizing application memory usage. Minimum size is 8 bytes.
        numericBuffer = new byte[Math.max(identifierSize, 8)];
        
        writeString(fileId);
        writeInt(identifierSize);
        writeLong(System.currentTimeMillis());
    }
    
    /**
     * Writes the header information of the given dump segment to the heap dump file.
     *
     * @param record the header information to write
     * @throws IOException if an error occurs while writing data
     */
    public void writeRecord(final HprofRecord record) throws IOException {
        
        writeByte(record.getRecordType().getTag());
        
        if (!record.isSubRecord()) {
            writeInt(0); // Timestamp relative to file header timestamp
            writeInt(record.getBodySize());
        }
    }
    
    @Override
    public void close() throws Exception {
        outputStream.flush();
        outputStream.close();
    }
    
    /**
     * Writes a null-terminated string to the heap dump file.
     *
     * @param value the string to write; the trailing null byte is added automatically and
     *        must not be included in the string
     * @throws IOException if an error occurs while writing data
     */
    public void writeString(final String value) throws IOException {
        outputStream.write(value.getBytes(StandardCharsets.UTF_8));
        outputStream.write('\0');
    }
    
    /**
     * Writes a single byte to the heap dump file.
     *
     * @param value the single byte to write
     * @throws IOException if an error occurs while writing data
     */
    public void writeByte(final byte value) throws IOException {
        outputStream.write(value);
    }

    /**
     * Writes a 2-byte short value to the heap dump file.
     *
     * @param value the short value to write
     * @throws IOException if an error occurs while writing data
     */
    public void writeShort(final short value) throws IOException {

        for (int i = 0, j = 8; i < 2; i++, j -= 8) {
            numericBuffer[i] = (byte) ((value >> j) & 0xFF);
        }

        outputStream.write(numericBuffer, 0, 2);
    }

    /**
     * Writes a 4-byte integer value to the heap dump file.
     *
     * @param value the integer value to write
     * @throws IOException if an error occurs while writing data
     */
    public void writeInt(final int value) throws IOException {

        for (int i = 0, j = 24; i < 4; i++, j -= 8) {
            numericBuffer[i] = (byte) ((value >> j) & 0xFF);
        }
        
        outputStream.write(numericBuffer, 0, 4);
    }
    
    /**
     * Writes an 8-byte long value to the heap dump file.
     *
     * @param value the long value to write
     * @throws IOException if an error occurs while writing data
     */
    public void writeLong(final long value) throws IOException {

        for (int i = 0, j = 56; i < 8; i++, j -= 8) {
            numericBuffer[i] = (byte) ((value >> j) & 0xFF);
        }
        
        outputStream.write(numericBuffer, 0, 8);
    }
    
    /**
     * Writes an object reference to the heap dump file. The number of bytes written depends on
     * the initially configured identifier size.
     *
     * @param value the object reference to write
     * @throws IOException if an error occurs while writing data
     */
    public void writeIdentifier(final long value) throws IOException {

        for (int i = 0, j = ((identifierSize * 8) - 8); i < identifierSize; i++, j -= 8) {
            numericBuffer[i] = (byte) ((value >> j) & 0xFF);
        }
        
        outputStream.write(numericBuffer, 0, identifierSize);
    }
    
    /**
     * Writes a byte array to the heap dump file.
     *
     * @param buffer the byte array to write
     * @throws IOException if an error occurs while writing data
     */
    public void write(final byte[] buffer) throws IOException {
        outputStream.write(buffer);
    }

    /**
     * Writes a portion of a byte array to the heap dump file.
     *
     * @param buffer the byte array from which to write data
     * @param off the start offset in the data array
     * @param len the number of bytes to write
     * @throws IOException if an error occurs while writing data
     */
    public void write(final byte[] buffer, final int off, final int len) throws IOException {
        outputStream.write(buffer, off, len);
    }
}
