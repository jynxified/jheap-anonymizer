package hack.jynxified.jheap_anonymizer.app;

/**
 * An enum containing all sub-level segment types of a heap dump that occur as part of the
 * top-level segments {@code HPROF_HEAP_DUMP} and {@code HPROF_HEAP_DUMP_SEGMENT}.
 */
public enum SubLevelRecordType implements RecordType {

    // Sub-level segments.
    HPROF_GC_ROOT_UNKNOWN((byte) 0xFF),
    HPROF_GC_ROOT_JNI_GLOBAL((byte) 0x01),
    HPROF_GC_ROOT_JNI_LOCAL((byte) 0x02),
    HPROF_GC_ROOT_JAVA_FRAME((byte) 0x03),
    HPROF_GC_ROOT_NATIVE_STACK((byte) 0x04),
    HPROF_GC_ROOT_STICKY_CLASS((byte) 0x05),
    HPROF_GC_ROOT_THREAD_BLOCK((byte) 0x06),
    HPROF_GC_ROOT_MONITOR_USED((byte) 0x07),
    HPROF_GC_ROOT_THREAD_OBJ((byte) 0x08),
    HPROF_GC_CLASS_DUMP((byte) 0x20),
    HPROF_GC_INSTANCE_DUMP((byte) 0x21),
    HPROF_GC_OBJ_ARRAY_DUMP((byte) 0x22),
    HPROF_GC_PRIM_ARRAY_DUMP((byte) 0x23),
    
    /**
     * Unknown sub-level segment. Does not occur in a heap dump itself, but is used by the
     * application logic as an indicator for an unrecognized segment type.
     */
    UNKNOWN((byte) 0x00);
    
    private final byte tag;
    
    /**
     * Creates a new enum constant.
     *
     * @param tag the byte value (tag) within a heap dump that identifies the segment
     */
    private SubLevelRecordType(final byte tag) {
        this.tag = tag;
    }
    
    @Override
    public byte getTag() {
        return tag;
    }
    
    @Override
    public boolean isSubRecord() {
        return true;
    }
    
    /**
     * Returns the enum constant corresponding to the given byte value (tag).
     *
     * @param tag the byte value for which to find a matching enum constant
     * @return the enum constant corresponding to the byte value, or {@link #UNKNOWN}
     *         if no matching enum constant exists for the byte value
     */
    public static SubLevelRecordType getEnumOf(final byte tag) {
        
        for (final SubLevelRecordType recordType : SubLevelRecordType.values()) {
            if (recordType.getTag() == tag) {
                return recordType;
            }
        }
        
        return UNKNOWN;
    }
}