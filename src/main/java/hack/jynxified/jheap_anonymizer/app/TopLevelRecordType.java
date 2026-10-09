package hack.jynxified.jheap_anonymizer.app;

/**
 * An enum containing all top-level segment types of a heap dump.
 */
public enum TopLevelRecordType implements RecordType {

    // Standard top-level segments.
    HPROF_UTF8((byte) 0x01),
    HPROF_LOAD_CLASS((byte) 0x02),
    HPROF_UNLOAD_CLASS((byte) 0x03),
    HPROF_FRAME((byte) 0x04),
    HPROF_TRACE((byte) 0x05),
    HPROF_ALLOC_SITES((byte) 0x06),
    HPROF_HEAP_SUMMARY((byte) 0x07),
    HPROF_START_THREAD((byte) 0x0A),
    HPROF_END_THREAD((byte) 0x0B),
    HPROF_HEAP_DUMP((byte) 0x0C),
    HPROF_CPU_SAMPLES((byte) 0x0D),
    HPROF_CONTROL_SETTINGS((byte) 0x0E),
    
    // Additional top-level segments introduced in version 1.0.2. The HPROF_HEAP_DUMP_SEGMENT type
    // may appear multiple times in a dump, each followed by sub-level segments. The end
    // of all segments is marked with HPROF_HEAP_DUMP_END.
    HPROF_HEAP_DUMP_SEGMENT((byte) 0x1C),
    HPROF_HEAP_DUMP_END((byte) 0x2C),
    
    /**
     * Unknown top-level segment. Does not occur in a heap dump itself, but is used by the
     * application logic as an indicator for an unrecognized segment type.
     */
    UNKNOWN((byte) 0x00);

    private final byte tag;
    
    /**
     * Creates a new enum constant.
     *
     * @param tag the byte value (tag) within a heap dump that identifies the segment
     */
    private TopLevelRecordType(final byte tag) {
        this.tag = tag;
    }
    
    @Override
    public byte getTag() {
        return tag;
    }
    
    @Override
    public boolean isSubRecord() {
        return false;
    }
    
    /**
     * Returns the enum constant corresponding to the given byte value (tag).
     *
     * @param tag the byte value for which to find a matching enum constant
     * @return the enum constant corresponding to the byte value, or {@link #UNKNOWN}
     *         if no matching enum constant exists for the byte value
     */
    public static TopLevelRecordType getEnumOf(final byte tag) {
        
        for (final TopLevelRecordType recordType : TopLevelRecordType.values()) {
            if (recordType.getTag() == tag) {
                return recordType;
            }
        }
        
        return UNKNOWN;
    }
}