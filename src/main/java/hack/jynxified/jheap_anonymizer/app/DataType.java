package hack.jynxified.jheap_anonymizer.app;

/**
 * Enum containing all data types that can occur in a heap dump.
 */
public enum DataType {

    /**
     * Unknown data type. Used whenever a data type from a heap dump cannot
     * be mapped to a known and supported data type.
     */
    UNKNOWN(0),

    /**
     * An array of objects or primitive types. Strictly speaking, such an array
     * is simply an object reference where each array holds a length specification
     * in addition to its elements.
     */
    ARRAY(1),

    /**
     * An object reference.
     */
    OBJECT(2),

    /**
     * A primitive boolean value ({@code boolean}).
     */
    BOOLEAN(4),

    /**
     * A primitive character value ({@code char}).
     */
    CHAR(5),

    /**
     * A primitive 32-bit floating-point value ({@code float}).
     */
    FLOAT(6),

    /**
     * A primitive 64-bit floating-point value ({@code double}).
     */
    DOUBLE(7),

    /**
     * A primitive byte value ({@code byte}).
     */
    BYTE(8),

    /**
     * A primitive 2-byte signed integer value ({@code short}).
     */
    SHORT(9),

    /**
     * A primitive 32-bit integer value ({@code int}).
     */
    INTEGER(10),

    /**
     * A primitive 64-bit integer value ({@code long}).
     */
    LONG(11);

    private final int typeId;

    /**
     * Creates a new enum constant.
     *
     * @param typeId the type ID of the data type as used in the heap dump
     */
    private DataType(final int typeId) {
        this.typeId = typeId;
    }

    /**
     * Returns the type ID of the data type as used in the heap dump.
     *
     * @return the type ID of the data type
     */
    public int getTypeId() {
        return typeId;
    }

    /**
     * Returns the enum constant corresponding to the given type ID.
     *
     * @param typeId the type ID for which to find a matching enum constant
     * @return the enum constant corresponding to the type ID, or {@link #UNKNOWN}
     *         if the type ID is unknown and could not be resolved
     */
    public static DataType getTypeFor(final int typeId) {

        for (final DataType dataType : DataType.values()) {
            if (dataType.getTypeId() == typeId) {
                return dataType;
            }
        }

        return UNKNOWN;
    }

    /**
     * Checks whether the given type ID represents an object reference ({@link #OBJECT} or {@link #ARRAY}).
     *
     * @param typeId the type ID to check
     * @return {@code true} if the given type ID represents an object reference;
     *         {@code false} otherwise
     */
    public static boolean isReference(final int typeId) {
        final DataType dataType = DataType.getTypeFor(typeId);
        return dataType == DataType.OBJECT || dataType == DataType.ARRAY;
    }
}
