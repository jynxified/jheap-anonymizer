package hack.jynxified.jheap_anonymizer.app;

import java.util.Arrays;

/**
 * Metadata for a class from the heap dump.
 */
public class ClassMetaInfo {

	private final long classId;
	private final long superClassId;
	private final byte[] instanceFieldTypes;
	
	/**
	 * Creates a new instance of the class.
	 *
	 * @param classId the ID of the class as specified in the {@code HPROF_GC_CLASS_DUMP} dump segment
	 * @param superClassId the ID of the immediate superclass of this class as specified in the
	 *        {@code HPROF_GC_CLASS_DUMP} dump segment; may be 0 if the class has no superclass
	 * @param instanceFieldTypes the data types of all instance variables of the class, in the order
	 *        they appear in the class and in which their live data is stored in the
	 *        {@code HPROF_GC_INSTANCE_DUMP} dump segment
	 */
	public ClassMetaInfo(final long classId, final long superClassId, final byte[] instanceFieldTypes) {
		this.classId = classId;
		this.superClassId = superClassId;
		this.instanceFieldTypes = instanceFieldTypes;
	}
	
	/**
	 * Returns the ID of the class as specified in the {@code HPROF_GC_CLASS_DUMP} dump segment.
	 *
	 * @return the ID of the class
	 */
	public long getClassId() {
		return classId;
	}
	
	/**
	 * Returns the ID of the immediate superclass of this class as specified in the
	 * {@code HPROF_GC_CLASS_DUMP} dump segment.
	 *
	 * @return the ID of the superclass, or 0 if the class has no superclass
	 */
	public long getSuperClassId() {
		return superClassId;
	}
	
	/**
	 * Returns the data types of all instance variables of the class, in the order
	 * they appear in the class and in which their live data is stored in the
	 * {@code HPROF_GC_INSTANCE_DUMP} dump segment.
	 *
	 * @return the data types of all instance variables of the class
	 */
	public byte[] getInstanceFieldTypes() {
		return instanceFieldTypes;
	}

	@Override
	public String toString() {
		return "ClassMetaInfo [classId=" + classId + ", superClassId=" + superClassId + ", instanceFieldTypes="
				+ Arrays.toString(instanceFieldTypes) + "]";
	}
}
