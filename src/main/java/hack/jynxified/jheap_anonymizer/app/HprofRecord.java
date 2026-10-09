package hack.jynxified.jheap_anonymizer.app;

/**
 * Header information of an individual dump segment (record).
 */
public class HprofRecord {
    
    private final RecordType recordType;
    private final int bodySize;
    private final long startPos;

    /**
     * Creates a new instance of the class.
     *
     * @param recordType the type of the segment
     * @param bodySize the total size of the segment payload in bytes, excluding header information
     * @param startPos the start position of the segment within the source file (0-based)
     */
    public HprofRecord(final RecordType recordType, final int bodySize, final long startPos) {

        this.recordType = recordType;
        this.bodySize = bodySize;
        this.startPos = startPos;
    }

    /**
     * Returns the type of the segment.
     *
     * @return the type of the segment
     */
    public RecordType getRecordType() {
        return recordType;
    }

    /**
     * Returns the total size of the segment payload in bytes.
     *
     * @return the total size of the segment payload in bytes
     */
    public int getBodySize() {
        return bodySize;
    }

    /**
     * Returns the start position of the segment within the source file (0-based).
     *
     * @return the start position of the segment within the source file (0-based)
     */
    public long getStartPos() {
        return startPos;
    }
    
    /**
     * Indicates whether the segment is a sub-level segment.
     *
     * @return {@code true} if the segment is a sub-level segment; {@code false} otherwise
     */
    public boolean isSubRecord() {
        return recordType.isSubRecord();
    }

    /**
     * Indicates whether the record matches any of the specified types.
     *
     * @param recordTypes the record types to check against
     * @return {@code true} if the record's type matches any of the provided types;
     *         {@code false} otherwise
     */
    public boolean isType(final RecordType... recordTypes) {
        
        for (final RecordType currentRecordType : recordTypes) {
            if (recordType.equals(currentRecordType)) {
                return true;
            }
        }
        
        return false;
    }

    @Override
    public String toString() {
        return "HprofRecord [recordType=" + recordType + ", bodySize=" + bodySize + ", startPos=" + startPos + "]";
    }
}