package hack.jynxified.jheap_anonymizer.app;

/**
 * Central interface for all enums defining segment types within a dump.
 */
public interface RecordType {

    /**
     * Returns the byte value (the "tag") used to identify the segment in the heap dump.
     *
     * @return the byte value (the "tag") used to identify the segment in the heap dump
     */
    byte getTag();

    /**
     * Returns the name of the enum constant.
     *
     * @return the name of the enum constant
     */
    String name();
    
    /**
     * Indicates whether the enum constant represents a sub-level segment or a top-level segment
     * of the dump. Sub-level segments are those entries within a dump that follow as sub-entries of a
     * segment of type {@code HPROF_HEAP_DUMP} or {@code HPROF_HEAP_DUMP_SEGMENT}. All other segments are top-level segments.
     *
     * @return {@code true} if the enum constant represents a sub-level segment;
     *         {@code false} otherwise
     */
    boolean isSubRecord();
}
